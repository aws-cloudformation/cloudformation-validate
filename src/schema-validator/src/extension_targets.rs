//! Target-aware evaluation of the reviewed extension fragments.
//!
//! Each embedded application binds one owning rule to one reviewed target of
//! one resource type (`src/data-source/src/extension_grammar.rs` derives them at
//! build time). The store compiles every record once, through the same grammar
//! the build and the maintenance gate use, and refuses anything it cannot
//! report faithfully. The evaluator reads each target's value per deployment
//! scenario as a `ResolvedValue` tree and judges every assertion with three
//! outcomes: it holds, it fails, or it is unknown because a value it depends on
//! is decided at deployment. Only a failure is reported, so one dynamic leaf
//! silences exactly the checks that read it and nothing else on the resource.

use crate::validate::{
    ScenarioFilterScope, active_scenario_filter, assignment_condition_map, build_diagnostic_conditional,
    collect_outer_resolved_scenarios, is_satisfiable, outer_resolved_scenarios, property_scenario_assignments,
    scenario_consistent_with_filter, try_merge_assignments,
};
use data_source::extension_grammar::{
    Assertion, Branch, Condition, ExtensionApplicationsDocument, FragmentSchema, Predicate, PropertyAssertion,
    PropertyCondition, Scalar, TypeName, ValueConstraint, compile_fragment,
};
use data_source::rule_data::{PathSegment, ResourcePropertyPath};
use diagnostics::Diagnostic;
use rules::lookup_rule;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use template_model::coercion::{coerce_to_number, coerce_to_string, scalar_eq, type_compatible};
use template_model::consts::{
    FN_IF, KEY_PROPERTIES, MARKER_CONDITIONAL, MARKER_DYNAMIC, MARKER_ENUM, MARKER_INTRINSIC, MARKER_REF,
    MAX_SCENARIO_COMBINATIONS, MAX_SCHEMA_SCENARIO_ASSIGNMENTS,
};
use template_model::resolver::{MapEntry, ResolvedValue};
use template_model::{BudgetKind, JsonValue, SemanticModel, compile_pattern, quote, render_value, render_value_list};

/// Members whose string value the service accepts in any letter case, as
/// reviewed paths. `enum` and `const` comparisons at these members ignore
/// case; every other string compares exactly, as JSON Schema does. RDS takes
/// the DB instance engine name in any case: the resource's documented template
/// example spells it `MySQL` while the documented valid values are lowercase.
const CASE_INSENSITIVE_MEMBERS: &[&str] = &["Resources/AWS::RDS::DBInstance/Properties/Engine"];

/// The embedded applications, compiled and indexed by exact resource type.
#[derive(Debug)]
pub struct TargetedExtensionStore {
    applications: HashMap<String, Vec<TargetedApplication>>,
}

/// One reviewed owner bound to one target of one resource type.
#[derive(Debug)]
pub struct TargetedApplication {
    owner: String,
    /// The reviewed target from `Properties` down; a wildcard stands for every
    /// list index or map key at that depth.
    target: Vec<PathSegment>,
    schema: FragmentSchema,
    /// What the schema reads of each instance: the instance value itself, or
    /// only the recursive member paths of each independent assertion. Reading
    /// one assertion at a time keeps a finding's conditions to the leaves it
    /// depends on, so an unrelated conditional property neither multiplies,
    /// tags nor hides it.
    reads: InstanceReads,
    /// The [`CASE_INSENSITIVE_MEMBERS`] under this target, as member paths
    /// relative to the instance; an empty path is the instance itself.
    case_insensitive_members: BTreeSet<Vec<String>>,
    /// The owner's registered description, the lead-in of a finding against a
    /// whole configuration.
    owner_description: &'static str,
}

#[derive(Debug, PartialEq, Eq)]
enum InstanceReads {
    Value,
    Members(Vec<AssertionReads>),
}

/// One assertion that holds or fails independently of the others.
#[derive(Debug, PartialEq, Eq)]
struct AssertionReads {
    schema: FragmentSchema,
}

struct ReadExpansion {
    assignment: HashMap<String, bool>,
    paths: BTreeSet<Vec<String>>,
}

struct ConditionalRead<'a> {
    prefix: Vec<String>,
    condition: &'a Condition,
    then: Option<&'a Branch>,
    otherwise: Option<&'a Branch>,
}

impl TargetedExtensionStore {
    /// Compiles the embedded applications document. Every record must name a
    /// registered rule, parse as a reviewed target, compile under the shared
    /// grammar with every pattern compilable, and be the only record for its
    /// owner and target; any other document is refused rather than evaluated
    /// in part.
    pub(crate) fn load(bytes: &[u8]) -> Result<Self, String> {
        let document: ExtensionApplicationsDocument = serde_json::from_slice(bytes)
            .map_err(|error| format!("the embedded extension applications are not the expected document: {error}"))?;
        let mut applications: HashMap<String, Vec<TargetedApplication>> = HashMap::new();
        let mut bound = BTreeSet::new();
        for record in document.extension_applications {
            let context = format!("{} (owner {})", record.fragment, record.owner);
            let Some(owner) = lookup_rule(&record.owner) else {
                return Err(format!("{context} names a rule the registry does not define"));
            };
            let reviewed_target = format!("Resources/{}/{}", record.resource_type, record.target.join("/"));
            let path = ResourcePropertyPath::parse_including_properties_root(&reviewed_target)
                .map_err(|error| format!("{context} names a target that does not parse: {error}"))?;
            if !bound.insert((record.owner.clone(), reviewed_target.clone())) {
                return Err(format!("{context} is applied at {reviewed_target} more than once"));
            }
            let schema = compile_fragment(&record.schema).map_err(|error| format!("{context} {error}"))?;
            if let Some(pattern) = first_uncompilable_pattern(&schema) {
                return Err(format!("{context} states the pattern '{pattern}', which does not compile"));
            }
            let reads = instance_reads(&schema);
            let case_insensitive_members = case_insensitive_members_under(&path)?;
            applications.entry(path.resource_type).or_default().push(TargetedApplication {
                owner: record.owner,
                target: path.segments,
                schema,
                reads,
                case_insensitive_members,
                owner_description: owner.description,
            });
        }
        Ok(Self { applications })
    }

    /// The applications reviewed for exactly `resource_type`; a fragment synced
    /// under another type's directory applies here only when its review says so.
    pub(crate) fn applications_for(&self, resource_type: &str) -> &[TargetedApplication] {
        self.applications.get(resource_type).map(Vec::as_slice).unwrap_or_default()
    }

    /// Every rule id a targeted application reports under, each once, sorted.
    pub(crate) fn owner_ids(&self) -> Vec<&str> {
        let owners: BTreeSet<&str> =
            self.applications.values().flatten().map(|application| application.owner.as_str()).collect();
        owners.into_iter().collect()
    }

    /// Evaluates every application of the resource's type at its reviewed
    /// targets and appends one diagnostic per distinct violation.
    pub(crate) fn validate_resource(&self, out: &mut Vec<Diagnostic>, model: &Arc<SemanticModel>, rid: &str) {
        let Some(resource) = model.resources.get(rid) else {
            return;
        };
        // When `Properties` itself is an intrinsic, which members exist cannot be
        // known, so no absence may be reported.
        if resource.properties_dynamic {
            return;
        }
        let Some(seed) = active_scenario_filter(model, rid) else {
            return;
        };
        let mut reported = BTreeSet::new();
        for application in self.applications_for(&resource.resource_type) {
            application.validate(out, model, rid, &seed, &mut reported);
        }
    }
}

impl TargetedApplication {
    #[cfg(test)]
    fn owner(&self) -> &str {
        &self.owner
    }

    #[cfg(test)]
    fn target(&self) -> &[PathSegment] {
        &self.target
    }

    fn validate(
        &self,
        out: &mut Vec<Diagnostic>,
        model: &Arc<SemanticModel>,
        rid: &str,
        seed: &HashMap<String, bool>,
        reported: &mut BTreeSet<ReportedViolation>,
    ) {
        let Some((properties, nested)) = self.target.split_first() else {
            return;
        };
        let mut instance_paths = Vec::new();
        collect_instance_paths(model, rid, segment_name(properties), nested, &mut instance_paths);
        for instance_path in instance_paths {
            let findings = match &self.reads {
                InstanceReads::Value => self.evaluate_value(model, rid, seed, &instance_path),
                InstanceReads::Members(assertions) => {
                    self.evaluate_members(model, rid, seed, &instance_path, assertions)
                }
            };
            for (violation, world) in findings {
                let full_path = violation.path_from(&instance_path);
                let key = ReportedViolation {
                    owner: self.owner.clone(),
                    path: full_path.clone(),
                    message: violation.message.clone(),
                    conditions: world.iter().map(|(name, value)| (name.clone(), *value)).collect(),
                };
                if !reported.insert(key) {
                    continue;
                }
                out.push(build_diagnostic_conditional(
                    &self.owner,
                    &violation.message,
                    model,
                    rid,
                    &full_path,
                    violation.fix.as_deref(),
                    assignment_condition_map(&world),
                ));
            }
        }
    }

    /// Every deployment scenario of the instance value, judged whole. A value
    /// that comes from a parameter the deployment still decides (its `Default`
    /// or one of its `AllowedValues`, with no caller override) is unknown, as
    /// every other value judgement in this crate treats it.
    fn evaluate_value(
        &self,
        model: &Arc<SemanticModel>,
        rid: &str,
        seed: &HashMap<String, bool>,
        instance_path: &str,
    ) -> Vec<(Violation, HashMap<String, bool>)> {
        let Some(scenarios) = expanded_scenarios(model, rid, instance_path) else {
            return Vec::new();
        };
        let mut findings = Vec::new();
        for (value, conditions) in scenarios.iter() {
            if Node::Resolved(value).is_null() {
                continue;
            }
            let Some(world) = reachable_world(model, seed, conditions) else {
                continue;
            };
            let projected = with_deployment_decided_values_unknown(model, rid, instance_path, value, conditions);
            findings.extend(
                evaluate_schema(&self.schema, Node::Resolved(&projected), &self.instance_scope(), &[])
                    .into_iter()
                    .map(|violation| (violation, world.clone())),
            );
        }
        findings
    }

    fn instance_scope(&self) -> MemberScope<'_> {
        MemberScope::instance(&self.case_insensitive_members, self.owner_description)
    }

    /// The instance as an object, assembled for each independent assertion per
    /// reachable assignment of the conditions that assertion's read paths
    /// depend on. The instance must itself be a present object in that world; a
    /// `null` or unknown instance has no members to judge. An assertion whose
    /// assignments exceed the budget is not judged, and the others still are.
    fn evaluate_members(
        &self,
        model: &Arc<SemanticModel>,
        rid: &str,
        seed: &HashMap<String, bool>,
        instance_path: &str,
        assertions: &[AssertionReads],
    ) -> Vec<(Violation, HashMap<String, bool>)> {
        let mut findings = Vec::new();
        for (instance, existence) in instance_scenarios(model, rid, seed, instance_path) {
            if !Node::Resolved(&instance).is_object() {
                continue;
            }
            for assertion in assertions {
                let Some(expansions) = expand_schema_read_paths(
                    model,
                    rid,
                    instance_path,
                    &instance,
                    &assertion.schema,
                    &self.instance_scope(),
                    &[],
                    vec![ReadExpansion { assignment: existence.clone(), paths: BTreeSet::new() }],
                ) else {
                    continue;
                };
                for expansion in expansions {
                    let paths: Vec<Vec<String>> = expansion.paths.into_iter().collect();
                    let projected = project_read_paths(&instance, &paths, &expansion.assignment);
                    let projected = with_deployment_decided_values_unknown(
                        model,
                        rid,
                        instance_path,
                        &projected,
                        &expansion.assignment,
                    );
                    findings.extend(
                        evaluate_schema(&assertion.schema, Node::Resolved(&projected), &self.instance_scope(), &[])
                            .into_iter()
                            .map(|violation| (violation, expansion.assignment.clone())),
                    );
                }
            }
        }
        findings
    }
}

fn segment_name(segment: &PathSegment) -> &str {
    match segment {
        PathSegment::Literal(name) => name,
        PathSegment::Wildcard => "*",
    }
}

/// The declared case-insensitive members at or below `target`, relative to it.
fn case_insensitive_members_under(target: &ResourcePropertyPath) -> Result<BTreeSet<Vec<String>>, String> {
    let mut members = BTreeSet::new();
    for declared in CASE_INSENSITIVE_MEMBERS {
        let declared_path = ResourcePropertyPath::parse_including_properties_root(declared)
            .map_err(|error| format!("the case-insensitive member {declared} does not parse: {error}"))?;
        if declared_path.resource_type != target.resource_type || !declared_path.segments.starts_with(&target.segments)
        {
            continue;
        }
        members.insert(
            declared_path.segments[target.segments.len()..]
                .iter()
                .map(|segment| segment_name(segment).to_string())
                .collect(),
        );
    }
    Ok(members)
}

/// The member path from the evaluated instance to the node under judgement,
/// resolved against the application's case-insensitive members, and the
/// owner's registered description for findings against a whole configuration.
struct MemberScope<'a> {
    case_insensitive_members: &'a BTreeSet<Vec<String>>,
    owner_description: &'a str,
    path: Vec<String>,
}

impl MemberScope<'_> {
    fn instance<'a>(
        case_insensitive_members: &'a BTreeSet<Vec<String>>,
        owner_description: &'a str,
    ) -> MemberScope<'a> {
        MemberScope { case_insensitive_members, owner_description, path: Vec::new() }
    }

    fn member(&self, name: &str) -> Self {
        let mut path = self.path.clone();
        path.push(name.to_string());
        MemberScope {
            case_insensitive_members: self.case_insensitive_members,
            owner_description: self.owner_description,
            path,
        }
    }

    fn within(&self, segments: &[String]) -> Self {
        let mut path = self.path.clone();
        path.extend(segments.iter().cloned());
        MemberScope {
            case_insensitive_members: self.case_insensitive_members,
            owner_description: self.owner_description,
            path,
        }
    }

    fn ignores_case(&self) -> bool {
        self.case_insensitive_members.contains(&self.path)
    }
}

/// The dotted paths of every instance the target names: a literal segment
/// extends the path, a wildcard extends it once per list index or map key the
/// container holds in any scenario. An unknown container has no nameable
/// members and yields nothing; whether a literal path exists is decided when
/// the instance is read.
fn collect_instance_paths(
    model: &Arc<SemanticModel>,
    rid: &str,
    path: &str,
    remaining: &[PathSegment],
    instance_paths: &mut Vec<String>,
) {
    let Some((segment, rest)) = remaining.split_first() else {
        instance_paths.push(path.to_string());
        return;
    };
    match segment {
        PathSegment::Literal(name) => {
            collect_instance_paths(model, rid, &format!("{path}.{name}"), rest, instance_paths)
        }
        PathSegment::Wildcard => {
            let Some(scenarios) = expanded_scenarios(model, rid, path) else {
                return;
            };
            let child_segments: BTreeSet<String> = scenarios
                .iter()
                .flat_map(|(container, _)| Node::Resolved(container).children())
                .map(|(child_segment, _)| child_segment)
                .collect();
            for child_segment in sorted_by_index(child_segments) {
                collect_instance_paths(model, rid, &format!("{path}.{child_segment}"), rest, instance_paths);
            }
        }
    }
}

/// List indexes in numeric order, map keys after them in byte order.
fn sorted_by_index(segments: BTreeSet<String>) -> Vec<String> {
    let mut sorted: Vec<String> = segments.into_iter().collect();
    sorted.sort_by_key(|segment| (segment.parse::<usize>().map_err(|_| segment.clone()), segment.clone()));
    sorted
}

/// The scenarios of a value, or `None` when expanding them exhausted the
/// budget (recorded, as the provider path records it).
fn expanded_scenarios(
    model: &Arc<SemanticModel>,
    rid: &str,
    path: &str,
) -> Option<Arc<Vec<(ResolvedValue, HashMap<String, bool>)>>> {
    let (scenarios, was_curtailed) = model.resolve_scenarios_with_limit_shared(rid, path, MAX_SCENARIO_COMBINATIONS);
    if was_curtailed {
        if !model.scenario_budget_exhausted() {
            model.record_budget_exhaustion(BudgetKind::SchemaScenarioAssignments);
        }
        return None;
    }
    Some(scenarios)
}

/// The scenario's conditions joined with the seed, when the result is a world
/// the resource can be deployed in.
fn reachable_world(
    model: &Arc<SemanticModel>,
    seed: &HashMap<String, bool>,
    conditions: &HashMap<String, bool>,
) -> Option<HashMap<String, bool>> {
    if !is_satisfiable(model, conditions) || !scenario_consistent_with_filter(model, conditions) {
        return None;
    }
    let world = try_merge_assignments(seed, conditions)?;
    is_satisfiable(model, &world).then_some(world)
}

/// The instance value under each assignment of the conditions wrapping it,
/// without expanding the conditions inside it. The `Properties` object itself
/// is always present once a resource is: its authored members form the
/// instance, or, when the whole object is an `Fn::If`, each branch does.
fn instance_scenarios(
    model: &Arc<SemanticModel>,
    rid: &str,
    seed: &HashMap<String, bool>,
    instance_path: &str,
) -> Vec<(ResolvedValue, HashMap<String, bool>)> {
    let scenarios = if instance_path == KEY_PROPERTIES {
        let Some(resource) = model.resources.get(rid) else {
            return Vec::new();
        };
        if let Some(conditional) = resource.properties.get(FN_IF) {
            let mut branches = Vec::new();
            collect_outer_resolved_scenarios(conditional, &HashMap::new(), &mut branches);
            branches
        } else {
            let entries = resource
                .properties
                .iter()
                .map(|(key, value)| MapEntry { key: key.clone(), value: value.clone() })
                .collect();
            vec![(ResolvedValue::Map { entries }, HashMap::new())]
        }
    } else {
        outer_resolved_scenarios(model, rid, instance_path)
    };
    scenarios
        .into_iter()
        .filter_map(|(value, conditions)| reachable_world(model, seed, &conditions).map(|world| (value, world)))
        .collect()
}

fn expand_schema_read_paths(
    model: &Arc<SemanticModel>,
    rid: &str,
    instance_path: &str,
    instance: &ResolvedValue,
    schema: &FragmentSchema,
    scope: &MemberScope<'_>,
    prefix: &[String],
    expansions: Vec<ReadExpansion>,
) -> Option<Vec<ReadExpansion>> {
    let mut frontier_paths = BTreeSet::new();
    let mut conditionals = Vec::new();
    collect_schema_read_frontier(schema, prefix, &mut frontier_paths, &mut conditionals);
    let mut current = expand_read_paths(model, rid, instance_path, expansions, &frontier_paths)?;

    for conditional in conditionals {
        let mut next = Vec::new();
        for expansion in current {
            let paths: Vec<Vec<String>> = expansion.paths.iter().cloned().collect();
            let projected = project_read_paths(instance, &paths, &expansion.assignment);
            let projected =
                with_deployment_decided_values_unknown(model, rid, instance_path, &projected, &expansion.assignment);
            let Some(node) = node_at_path(Node::Resolved(&projected), &conditional.prefix) else {
                next.push(expansion);
                continue;
            };
            let conditional_scope = scope.within(&conditional.prefix);
            let selected = match evaluate_condition(conditional.condition, node, &conditional_scope) {
                Verdict::Holds => conditional.then,
                Verdict::Fails => conditional.otherwise,
                Verdict::Unknown => None,
            };
            let Some(Branch::Schema(selected_schema)) = selected else {
                next.push(expansion);
                continue;
            };
            if let Some(selected_expansions) = expand_schema_read_paths(
                model,
                rid,
                instance_path,
                instance,
                selected_schema,
                scope,
                &conditional.prefix,
                vec![expansion],
            ) {
                next.extend(selected_expansions);
            }
        }
        current = deduplicate_read_expansions(model, next)?;
    }

    Some(current)
}

fn expand_read_paths(
    model: &Arc<SemanticModel>,
    rid: &str,
    instance_path: &str,
    expansions: Vec<ReadExpansion>,
    read_paths: &BTreeSet<Vec<String>>,
) -> Option<Vec<ReadExpansion>> {
    if read_paths.is_empty() {
        return Some(expansions);
    }
    let qualified_paths: Vec<String> = read_paths
        .iter()
        .map(|segments| {
            if segments.is_empty() {
                instance_path.to_string()
            } else {
                format!("{instance_path}.{}", segments.join("."))
            }
        })
        .collect();
    let qualified_path_refs: Vec<&str> = qualified_paths.iter().map(String::as_str).collect();
    let mut expanded = Vec::new();
    for expansion in expansions {
        let assignments = {
            let _assignment_scope = ScenarioFilterScope::enter(expansion.assignment.clone());
            property_scenario_assignments(model, rid, &qualified_path_refs)
        }?;
        for assignment in assignments {
            let mut paths = expansion.paths.clone();
            paths.extend(read_paths.iter().cloned());
            expanded.push(ReadExpansion { assignment, paths });
        }
    }
    deduplicate_read_expansions(model, expanded)
}

fn deduplicate_read_expansions(
    model: &Arc<SemanticModel>,
    expansions: Vec<ReadExpansion>,
) -> Option<Vec<ReadExpansion>> {
    let mut distinct = Vec::new();
    let mut seen = BTreeSet::new();
    for expansion in expansions {
        let mut assignment: Vec<(String, bool)> =
            expansion.assignment.iter().map(|(name, value)| (name.clone(), *value)).collect();
        assignment.sort_unstable();
        let paths: Vec<Vec<String>> = expansion.paths.iter().cloned().collect();
        if seen.insert((assignment, paths)) {
            if distinct.len() == MAX_SCHEMA_SCENARIO_ASSIGNMENTS {
                model.record_budget_exhaustion(BudgetKind::SchemaScenarioAssignments);
                return None;
            }
            distinct.push(expansion);
        }
    }
    Some(distinct)
}

fn collect_schema_read_frontier<'a>(
    schema: &'a FragmentSchema,
    prefix: &[String],
    paths: &mut BTreeSet<Vec<String>>,
    conditionals: &mut Vec<ConditionalRead<'a>>,
) {
    for assertion in &schema.assertions {
        match assertion {
            Assertion::Properties(members) => {
                for (name, member) in members {
                    let mut member_path = prefix.to_vec();
                    member_path.push(name.clone());
                    match member {
                        PropertyAssertion::Forbidden => {
                            paths.insert(member_path);
                        }
                        PropertyAssertion::Schema(member_schema) => {
                            collect_schema_read_frontier(member_schema, &member_path, paths, conditionals);
                        }
                    }
                }
            }
            Assertion::Required(names) => {
                for name in names {
                    let mut member_path = prefix.to_vec();
                    member_path.push(name.clone());
                    paths.insert(member_path);
                }
            }
            Assertion::NoneOfRequired(sets) => {
                for name in sets.iter().flatten() {
                    let mut member_path = prefix.to_vec();
                    member_path.push(name.clone());
                    paths.insert(member_path);
                }
            }
            Assertion::Value(_) => {
                paths.insert(prefix.to_vec());
            }
            Assertion::AllOf(schemas) => {
                for nested_schema in schemas {
                    collect_schema_read_frontier(nested_schema, prefix, paths, conditionals);
                }
            }
            Assertion::Conditional { condition, then, otherwise } => {
                collect_condition_read_paths(condition, prefix, paths);
                conditionals.push(ConditionalRead {
                    prefix: prefix.to_vec(),
                    condition,
                    then: then.as_ref(),
                    otherwise: otherwise.as_ref(),
                });
            }
        }
    }
}

fn node_at_path<'a>(mut node: Node<'a>, path: &[String]) -> Option<Node<'a>> {
    for segment in path {
        node = node.member(segment)?;
    }
    Some(node)
}

fn project_read_paths(
    value: &ResolvedValue,
    paths: &[Vec<String>],
    assignment: &HashMap<String, bool>,
) -> ResolvedValue {
    let path_refs: Vec<&[String]> = paths.iter().map(Vec::as_slice).collect();
    project_value_for_paths(value, &path_refs, assignment)
}

fn project_value_for_paths(
    value: &ResolvedValue,
    paths: &[&[String]],
    assignment: &HashMap<String, bool>,
) -> ResolvedValue {
    if paths.iter().any(|path| path.is_empty()) {
        return select_scenario_value(value, assignment);
    }
    match value {
        ResolvedValue::Conditional { condition, if_true, if_false } => match assignment.get(condition) {
            Some(true) => project_value_for_paths(if_true, paths, assignment),
            Some(false) => project_value_for_paths(if_false, paths, assignment),
            None => {
                let if_true = project_value_for_paths(if_true, paths, assignment);
                let if_false = project_value_for_paths(if_false, paths, assignment);
                if if_true == if_false {
                    if_true
                } else {
                    ResolvedValue::Conditional {
                        condition: condition.clone(),
                        if_true: Box::new(if_true),
                        if_false: Box::new(if_false),
                    }
                }
            }
        },
        ResolvedValue::Enum { variants } => collapse_resolved_variants(
            variants.iter().map(|variant| project_value_for_paths(variant, paths, assignment)).collect(),
        ),
        ResolvedValue::Map { entries } => ResolvedValue::Map {
            entries: entries
                .iter()
                .filter_map(|entry| {
                    let child_paths: Vec<&[String]> = paths
                        .iter()
                        .filter_map(|path| {
                            let (member, remaining) = path.split_first()?;
                            (member == &entry.key).then_some(remaining)
                        })
                        .collect();
                    (!child_paths.is_empty()).then(|| MapEntry {
                        key: entry.key.clone(),
                        value: project_value_for_paths(&entry.value, &child_paths, assignment),
                    })
                })
                .collect(),
        },
        ResolvedValue::Concrete { value: JsonValue(Value::Object(members)) } => ResolvedValue::Map {
            entries: members
                .iter()
                .filter_map(|(member, member_json)| {
                    let child_paths: Vec<&[String]> = paths
                        .iter()
                        .filter_map(|path| {
                            let (read_member, remaining) = path.split_first()?;
                            (read_member == member).then_some(remaining)
                        })
                        .collect();
                    (!child_paths.is_empty()).then(|| MapEntry {
                        key: member.clone(),
                        value: project_value_for_paths(
                            &ResolvedValue::Concrete { value: JsonValue(member_json.clone()) },
                            &child_paths,
                            assignment,
                        ),
                    })
                })
                .collect(),
        },
        other => select_scenario_value(other, assignment),
    }
}

fn select_scenario_value(value: &ResolvedValue, assignment: &HashMap<String, bool>) -> ResolvedValue {
    match value {
        ResolvedValue::Conditional { condition, if_true, if_false } => match assignment.get(condition) {
            Some(true) => select_scenario_value(if_true, assignment),
            Some(false) => select_scenario_value(if_false, assignment),
            None => {
                let if_true = select_scenario_value(if_true, assignment);
                let if_false = select_scenario_value(if_false, assignment);
                if if_true == if_false {
                    if_true
                } else {
                    ResolvedValue::Conditional {
                        condition: condition.clone(),
                        if_true: Box::new(if_true),
                        if_false: Box::new(if_false),
                    }
                }
            }
        },
        ResolvedValue::Enum { variants } => collapse_resolved_variants(
            variants.iter().map(|variant| select_scenario_value(variant, assignment)).collect(),
        ),
        ResolvedValue::List { items } => {
            ResolvedValue::List { items: items.iter().map(|item| select_scenario_value(item, assignment)).collect() }
        }
        ResolvedValue::Map { entries } => ResolvedValue::Map {
            entries: entries
                .iter()
                .map(|entry| MapEntry {
                    key: entry.key.clone(),
                    value: select_scenario_value(&entry.value, assignment),
                })
                .collect(),
        },
        other => other.clone(),
    }
}

fn collapse_resolved_variants(variants: Vec<ResolvedValue>) -> ResolvedValue {
    let mut distinct = Vec::new();
    for variant in variants {
        if !distinct.contains(&variant) {
            distinct.push(variant);
        }
    }
    match distinct.as_slice() {
        [only] => only.clone(),
        _ => ResolvedValue::Enum { variants: distinct },
    }
}

/// The scenario's value at `path` with every part the deployment decides
/// replaced by an unknown: the value itself when a parameter or pseudo
/// parameter is authored at or above `path`, an intrinsic at `path` produces
/// the value from one, or one is authored below a value that has no authored
/// location in this deployment, otherwise exactly the members below it that are. The
/// resolver substitutes a `Default`, an `AllowedValues` candidate or the pseudo
/// parameter's default there, none of which is the deployment value, while the
/// literal members beside them stay judged.
fn with_deployment_decided_values_unknown(
    model: &Arc<SemanticModel>,
    rid: &str,
    path: &str,
    value: &ResolvedValue,
    conditions: &HashMap<String, bool>,
) -> ResolvedValue {
    if model.scenario_value_uses_unresolved_parameter(rid, path, conditions)
        || model.scenario_value_uses_pseudo_parameter(rid, path, conditions)
    {
        return ResolvedValue::Dynamic { reason: "the value is decided by a parameter at deployment".to_string() };
    }
    if !model.scenario_descendant_uses_unresolved_parameter(rid, path, conditions)
        && !model.scenario_uses_pseudo_parameter(rid, path, conditions)
    {
        return value.clone();
    }
    // A reference authored below a value that an intrinsic produced is an
    // operand of that intrinsic: the members the value has do not line up with
    // the authored paths below it, so the value is unknown as a whole.
    // shortcut: an operand the intrinsic does not use counts too, so a literal
    // an `Fn::Select` picks from beside a parameter item is not judged; upgrade
    // when the model records which operand a produced value came from.
    let Some(source_path) = model.scenario_source_path(rid, path, conditions) else {
        return ResolvedValue::Dynamic { reason: "the value has no authored location in this deployment".to_string() };
    };
    if model.is_from_intrinsic(rid, &source_path) {
        return ResolvedValue::Dynamic {
            reason: "the value is produced from a parameter decided at deployment".to_string(),
        };
    }
    let member = |segment: &str, member_value: &ResolvedValue| {
        with_deployment_decided_values_unknown(model, rid, &format!("{path}.{segment}"), member_value, conditions)
    };
    match value {
        ResolvedValue::Map { entries } => ResolvedValue::Map {
            entries: entries
                .iter()
                .map(|entry| MapEntry { key: entry.key.clone(), value: member(&entry.key, &entry.value) })
                .collect(),
        },
        ResolvedValue::List { items } => ResolvedValue::List {
            items: items.iter().enumerate().map(|(index, item)| member(&index.to_string(), item)).collect(),
        },
        ResolvedValue::Concrete { value: JsonValue(Value::Object(members)) } => ResolvedValue::Map {
            entries: members
                .iter()
                .map(|(key, member_json)| MapEntry {
                    key: key.clone(),
                    value: member(key, &ResolvedValue::Concrete { value: JsonValue(member_json.clone()) }),
                })
                .collect(),
        },
        ResolvedValue::Concrete { value: JsonValue(Value::Array(items)) } => ResolvedValue::List {
            items: items
                .iter()
                .enumerate()
                .map(|(index, item)| {
                    member(&index.to_string(), &ResolvedValue::Concrete { value: JsonValue(item.clone()) })
                })
                .collect(),
        },
        other => other.clone(),
    }
}

/// What a schema reads of each instance. A schema that judges the instance
/// itself needs every scenario; otherwise each independent assertion keeps only
/// the recursive member paths it consumes.
fn instance_reads(schema: &FragmentSchema) -> InstanceReads {
    let mut schema_paths = BTreeSet::new();
    collect_schema_read_paths(schema, &[], &mut schema_paths);
    if schema_paths.contains(&Vec::new()) {
        return InstanceReads::Value;
    }
    InstanceReads::Members(
        independent_assertions(schema)
            .into_iter()
            .map(|assertion| AssertionReads { schema: FragmentSchema { assertions: vec![assertion] } })
            .collect(),
    )
}

/// The schema's instance-level assertions split into parts that each hold or
/// fail on their own: `allOf` is flattened, and every member of `properties`,
/// every name of `required` and every set of the exclusivity idiom stands
/// alone. A conditional stays whole, its condition and branches one part.
fn independent_assertions(schema: &FragmentSchema) -> Vec<Assertion> {
    schema
        .assertions
        .iter()
        .flat_map(|assertion| match assertion {
            Assertion::AllOf(schemas) => schemas.iter().flat_map(independent_assertions).collect(),
            Assertion::Properties(members) => members
                .iter()
                .map(|(name, member)| Assertion::Properties(BTreeMap::from([(name.clone(), member.clone())])))
                .collect(),
            Assertion::Required(names) => names.iter().map(|name| Assertion::Required(vec![name.clone()])).collect(),
            Assertion::NoneOfRequired(sets) => {
                sets.iter().map(|set| Assertion::NoneOfRequired(vec![set.clone()])).collect()
            }
            Assertion::Value(_) | Assertion::Conditional { .. } => vec![assertion.clone()],
        })
        .collect()
}

fn collect_schema_read_paths(schema: &FragmentSchema, prefix: &[String], paths: &mut BTreeSet<Vec<String>>) {
    for assertion in &schema.assertions {
        match assertion {
            Assertion::Properties(members) => {
                for (name, member) in members {
                    let mut member_path = prefix.to_vec();
                    member_path.push(name.clone());
                    match member {
                        PropertyAssertion::Forbidden => {
                            paths.insert(member_path);
                        }
                        PropertyAssertion::Schema(schema) => {
                            collect_schema_read_paths(schema, &member_path, paths);
                        }
                    }
                }
            }
            Assertion::Required(names) => {
                for name in names {
                    let mut member_path = prefix.to_vec();
                    member_path.push(name.clone());
                    paths.insert(member_path);
                }
            }
            Assertion::NoneOfRequired(sets) => {
                for name in sets.iter().flatten() {
                    let mut member_path = prefix.to_vec();
                    member_path.push(name.clone());
                    paths.insert(member_path);
                }
            }
            Assertion::Value(_) => {
                paths.insert(prefix.to_vec());
            }
            Assertion::AllOf(schemas) => {
                for schema in schemas {
                    collect_schema_read_paths(schema, prefix, paths);
                }
            }
            Assertion::Conditional { condition, then, otherwise } => {
                collect_condition_read_paths(condition, prefix, paths);
                for branch in [then, otherwise].into_iter().flatten() {
                    if let Branch::Schema(schema) = branch {
                        collect_schema_read_paths(schema, prefix, paths);
                    }
                }
            }
        }
    }
}

fn collect_condition_read_paths(condition: &Condition, prefix: &[String], paths: &mut BTreeSet<Vec<String>>) {
    for predicate in &condition.predicates {
        match predicate {
            Predicate::Properties(members) => {
                for (name, member) in members {
                    let mut member_path = prefix.to_vec();
                    member_path.push(name.clone());
                    match member {
                        PropertyCondition::Absent => {
                            paths.insert(member_path);
                        }
                        PropertyCondition::Schema(condition) => {
                            collect_condition_read_paths(condition, &member_path, paths);
                        }
                    }
                }
            }
            Predicate::Required(names) => {
                for name in names {
                    let mut member_path = prefix.to_vec();
                    member_path.push(name.clone());
                    paths.insert(member_path);
                }
            }
            Predicate::Type(_) if prefix.is_empty() => {}
            Predicate::Type(_) | Predicate::Value(_) => {
                paths.insert(prefix.to_vec());
            }
            Predicate::AllOf(conditions) | Predicate::AnyOf(conditions) => {
                for condition in conditions {
                    collect_condition_read_paths(condition, prefix, paths);
                }
            }
            Predicate::Not(condition) => collect_condition_read_paths(condition, prefix, paths),
        }
    }
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct ReportedViolation {
    owner: String,
    path: String,
    message: String,
    conditions: BTreeSet<(String, bool)>,
}

/// A value inside one resolved scenario: the resolver's own tree, or plain JSON
/// once the walk has entered a concrete subtree.
#[derive(Clone, Copy)]
enum Node<'a> {
    Resolved(&'a ResolvedValue),
    Json(&'a Value),
}

impl<'a> Node<'a> {
    /// Whether the value is decided at deployment: a reference, an unresolved
    /// intrinsic, or any marker the serializer leaves for one. Conditions and
    /// enumerations are expanded before evaluation, so one left behind is also
    /// unknown rather than guessed.
    fn is_unknown(self) -> bool {
        match self {
            Node::Resolved(
                ResolvedValue::Dynamic { .. }
                | ResolvedValue::TypedDynamic { .. }
                | ResolvedValue::Reference { .. }
                | ResolvedValue::Conditional { .. }
                | ResolvedValue::Enum { .. },
            ) => true,
            Node::Resolved(ResolvedValue::Concrete { value }) => is_marker_object(value),
            Node::Resolved(ResolvedValue::List { .. } | ResolvedValue::Map { .. }) => false,
            Node::Json(value) => is_marker_object(value),
        }
    }

    fn is_object(self) -> bool {
        match self {
            Node::Resolved(ResolvedValue::Map { .. }) => true,
            Node::Resolved(ResolvedValue::Concrete { value }) => value.is_object() && !is_marker_object(value),
            Node::Json(value) => value.is_object() && !is_marker_object(value),
            Node::Resolved(_) => false,
        }
    }

    /// The named member when it is present with a value; a `null` member is
    /// `AWS::NoValue` and therefore absent.
    fn member(self, name: &str) -> Option<Node<'a>> {
        let child = match self {
            Node::Resolved(ResolvedValue::Map { entries }) => {
                entries.iter().find(|entry| entry.key == name).map(|entry| Node::Resolved(&entry.value))
            }
            Node::Resolved(ResolvedValue::Concrete { value }) => value.get(name).map(Node::Json),
            Node::Json(value) => value.get(name).map(Node::Json),
            Node::Resolved(_) => None,
        };
        child.filter(|child| !child.is_null())
    }

    fn is_null(self) -> bool {
        match self {
            Node::Resolved(ResolvedValue::Concrete { value }) => value.is_null(),
            Node::Json(value) => value.is_null(),
            Node::Resolved(_) => false,
        }
    }

    /// Every present list item or map member with its path segment; a `null`
    /// item keeps its index for the items after it but is itself absent.
    fn children(self) -> Vec<(String, Node<'a>)> {
        let children: Vec<(String, Node<'a>)> = match self {
            Node::Resolved(ResolvedValue::List { items }) => {
                items.iter().enumerate().map(|(index, item)| (index.to_string(), Node::Resolved(item))).collect()
            }
            Node::Resolved(ResolvedValue::Map { entries }) => {
                entries.iter().map(|entry| (entry.key.clone(), Node::Resolved(&entry.value))).collect()
            }
            Node::Resolved(ResolvedValue::Concrete { value }) => json_children(value),
            Node::Json(value) => json_children(value),
            Node::Resolved(_) => Vec::new(),
        };
        children.into_iter().filter(|(_, child)| !child.is_null()).collect()
    }

    /// The concrete JSON of a scalar or container, or `None` while the value is
    /// unknown or a container with unknown members.
    fn concrete(self) -> Option<&'a Value> {
        match self {
            Node::Resolved(ResolvedValue::Concrete { value }) if !is_marker_object(value) => Some(value),
            Node::Json(value) if !is_marker_object(value) => Some(value),
            _ => None,
        }
    }

    /// The container type of a value whose members are not all concrete.
    fn container_type(self) -> Option<TypeName> {
        match self {
            Node::Resolved(ResolvedValue::List { .. }) => Some(TypeName::Array),
            Node::Resolved(ResolvedValue::Map { .. }) => Some(TypeName::Object),
            _ => None,
        }
    }

    /// How many items a list holds once `AWS::NoValue` items are removed, or
    /// `None` when the value is not a known list.
    fn item_count(self) -> Option<usize> {
        match self {
            Node::Resolved(ResolvedValue::List { items }) => {
                Some(items.iter().filter(|item| !Node::Resolved(item).is_null()).count())
            }
            _ => self.concrete()?.as_array().map(|items| items.iter().filter(|item| !item.is_null()).count()),
        }
    }
}

fn json_children<'a>(value: &'a Value) -> Vec<(String, Node<'a>)> {
    match value {
        Value::Array(items) => {
            items.iter().enumerate().map(|(index, item)| (index.to_string(), Node::Json(item))).collect()
        }
        Value::Object(members) if !is_marker_object(value) => {
            members.iter().map(|(key, member)| (key.clone(), Node::Json(member))).collect()
        }
        _ => Vec::new(),
    }
}

fn is_marker_object(value: &Value) -> bool {
    value.as_object().is_some_and(|members| {
        [MARKER_DYNAMIC, MARKER_REF, MARKER_INTRINSIC, MARKER_CONDITIONAL, MARKER_ENUM]
            .iter()
            .any(|marker| members.contains_key(*marker))
    })
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Verdict {
    Holds,
    Fails,
    Unknown,
}

impl Verdict {
    fn from_bool(holds: bool) -> Self {
        if holds { Verdict::Holds } else { Verdict::Fails }
    }

    fn negated(self) -> Self {
        match self {
            Verdict::Holds => Verdict::Fails,
            Verdict::Fails => Verdict::Holds,
            Verdict::Unknown => Verdict::Unknown,
        }
    }
}

/// Every verdict must hold; one failure decides, otherwise one unknown does.
fn all_of(verdicts: impl IntoIterator<Item = Verdict>) -> Verdict {
    let mut outcome = Verdict::Holds;
    for verdict in verdicts {
        match verdict {
            Verdict::Fails => return Verdict::Fails,
            Verdict::Unknown => outcome = Verdict::Unknown,
            Verdict::Holds => {}
        }
    }
    outcome
}

/// At least one verdict must hold; one success decides, otherwise one unknown does.
fn any_of(verdicts: impl IntoIterator<Item = Verdict>) -> Verdict {
    let mut outcome = Verdict::Fails;
    for verdict in verdicts {
        match verdict {
            Verdict::Holds => return Verdict::Holds,
            Verdict::Unknown => outcome = Verdict::Unknown,
            Verdict::Fails => {}
        }
    }
    outcome
}

/// One failed assertion: where it failed relative to the instance and what to
/// report. `relative_path` is empty for the instance itself.
#[derive(Debug, PartialEq, Eq)]
struct Violation {
    relative_path: Vec<String>,
    message: String,
    fix: Option<String>,
}

impl Violation {
    fn at_instance(message: String, fix: Option<String>) -> Self {
        Violation { relative_path: Vec::new(), message, fix }
    }

    fn at_member(member: &str, message: String) -> Self {
        Violation { relative_path: vec![member.to_string()], message, fix: None }
    }

    fn within(mut self, member: &str) -> Self {
        self.relative_path.insert(0, member.to_string());
        self
    }

    fn path_from(&self, instance_path: &str) -> String {
        let mut path = instance_path.to_string();
        for segment in &self.relative_path {
            path.push('.');
            path.push_str(segment);
        }
        path
    }
}

/// `trail` holds the rendered conditions of every enclosing branch, for the
/// message tail.
fn evaluate_schema(
    schema: &FragmentSchema,
    node: Node<'_>,
    scope: &MemberScope<'_>,
    trail: &[String],
) -> Vec<Violation> {
    schema.assertions.iter().flat_map(|assertion| evaluate_assertion(assertion, node, scope, trail)).collect()
}

fn evaluate_assertion(
    assertion: &Assertion,
    node: Node<'_>,
    scope: &MemberScope<'_>,
    trail: &[String],
) -> Vec<Violation> {
    match assertion {
        Assertion::Properties(members) => {
            if !node.is_object() {
                return Vec::new();
            }
            members
                .iter()
                .filter_map(|(name, member_assertion)| node.member(name).map(|member| (name, member_assertion, member)))
                .flat_map(|(name, member_assertion, member)| match member_assertion {
                    PropertyAssertion::Forbidden => {
                        vec![Violation::at_member(
                            name,
                            format!("{} is not allowed{}", quote(name), condition_tail(trail)),
                        )]
                    }
                    PropertyAssertion::Schema(member_schema) => {
                        evaluate_schema(member_schema, member, &scope.member(name), trail)
                            .into_iter()
                            .map(|violation| violation.within(name))
                            .collect()
                    }
                })
                .collect()
        }
        Assertion::Required(names) => {
            if !node.is_object() {
                return Vec::new();
            }
            names
                .iter()
                .filter(|name| node.member(name).is_none())
                .map(|name| {
                    Violation::at_instance(
                        format!("{} is a required property{}", quote(name), condition_tail(trail)),
                        Some(format!("Add {}", quote(name))),
                    )
                })
                .collect()
        }
        Assertion::Value(constraint) => match check_value(constraint, node, scope.ignores_case()) {
            ValueCheck::Fails(message) => {
                vec![Violation::at_instance(format!("{message}{}", condition_tail(trail)), None)]
            }
            ValueCheck::Holds | ValueCheck::Unknown => Vec::new(),
        },
        Assertion::AllOf(schemas) => {
            schemas.iter().flat_map(|schema| evaluate_schema(schema, node, scope, trail)).collect()
        }
        Assertion::Conditional { condition, then, otherwise } => {
            let verdict = evaluate_condition(condition, node, scope);
            let (branch, clause) = match verdict {
                Verdict::Holds => (then.as_ref(), render_condition(condition)),
                Verdict::Fails => (otherwise.as_ref(), negated_clause(condition, "")),
                Verdict::Unknown => return Vec::new(),
            };
            let Some(branch) = branch else {
                return Vec::new();
            };
            match branch {
                // A whole configuration is reported by the values the template
                // authored, so the message stays short however many values the
                // condition enumerates.
                Branch::Invalid => {
                    let authored = match verdict {
                        Verdict::Holds => render_authored_condition(condition, node),
                        _ => clause,
                    };
                    let configuration = authored.map(|clause| format!(": {clause}")).unwrap_or_default();
                    vec![Violation::at_instance(
                        format!("{}{configuration}{}", scope.owner_description, condition_tail(trail)),
                        None,
                    )]
                }
                Branch::Schema(schema) => {
                    let mut branch_trail = trail.to_vec();
                    branch_trail.extend(clause);
                    evaluate_schema(schema, node, scope, &branch_trail)
                }
            }
        }
        Assertion::NoneOfRequired(member_sets) => {
            if !node.is_object() {
                return Vec::new();
            }
            member_sets
                .iter()
                .filter(|members| members.iter().all(|name| node.member(name).is_some()))
                .filter_map(|members| {
                    let (first, others) = members.split_first()?;
                    let message = if others.is_empty() {
                        format!("{} is not allowed{}", quote(first), condition_tail(trail))
                    } else {
                        let named: Vec<String> = members.iter().map(quote).collect();
                        format!("{} are not allowed together{}", named.join(" and "), condition_tail(trail))
                    };
                    Some(Violation::at_member(first, message))
                })
                .collect()
        }
    }
}

/// The message tail naming the branch conditions, or nothing at the top level.
fn condition_tail(trail: &[String]) -> String {
    if trail.is_empty() { String::new() } else { format!(" when {}", trail.join(" and ")) }
}

/// What one value constraint says about a node.
enum ValueCheck {
    Holds,
    /// The constraint is broken; the message names the value and the bound.
    Fails(String),
    /// The value, or the part of it the constraint reads, is decided at deployment.
    Unknown,
}

impl ValueCheck {
    fn from_failure(failure: Option<String>) -> Self {
        match failure {
            Some(message) => ValueCheck::Fails(message),
            None => ValueCheck::Holds,
        }
    }

    fn verdict(&self) -> Verdict {
        match self {
            ValueCheck::Holds => Verdict::Holds,
            ValueCheck::Fails(_) => Verdict::Fails,
            ValueCheck::Unknown => Verdict::Unknown,
        }
    }
}

/// Item counts are known for a list whose items are not all concrete, and a
/// known list or object is decided by every other constraint without its
/// members: it matches no scalar of an `enum` or `const`, and the remaining
/// constraints are outside their scope on it. Anything else needs the concrete
/// value. A constraint outside its scope (a bound on a non-number, a pattern on
/// a container) holds, as in JSON Schema. `ignores_case` is the node's declared
/// text comparison for `enum` and `const`.
fn check_value(constraint: &ValueConstraint, node: Node<'_>, ignores_case: bool) -> ValueCheck {
    match constraint {
        ValueConstraint::MinItems(bound) => match node.item_count() {
            Some(count) if (count as u64) < *bound => {
                ValueCheck::Fails(format!("the list has {count} items, fewer than the minimum of {bound}"))
            }
            Some(_) => ValueCheck::Holds,
            None if node.is_unknown() => ValueCheck::Unknown,
            None => ValueCheck::Holds,
        },
        ValueConstraint::MaxItems(bound) => match node.item_count() {
            Some(count) if (count as u64) > *bound => {
                ValueCheck::Fails(format!("the list has {count} items, more than the maximum of {bound}"))
            }
            Some(_) => ValueCheck::Holds,
            None if node.is_unknown() => ValueCheck::Unknown,
            None => ValueCheck::Holds,
        },
        scalar_constraint => match (node.concrete(), node.container_type()) {
            (Some(value), _) => ValueCheck::from_failure(scalar_failure(scalar_constraint, value, ignores_case)),
            (None, Some(container)) => ValueCheck::from_failure(container_failure(scalar_constraint, container)),
            (None, None) => ValueCheck::Unknown,
        },
    }
}

/// What a scalar constraint says about a known list or object whose members are
/// not all concrete.
fn container_failure(constraint: &ValueConstraint, container: TypeName) -> Option<String> {
    let found = match container {
        TypeName::Array => "a list",
        _ => "an object",
    };
    match constraint {
        ValueConstraint::Enum(allowed) => {
            Some(format!("{found} is not one of {}", render_value_list(&scalars_to_json(allowed))))
        }
        ValueConstraint::Const(expected) => {
            Some(format!("{found} does not equal {}", render_value(&scalar_to_json(expected))))
        }
        _ => None,
    }
}

fn scalar_failure(constraint: &ValueConstraint, value: &Value, ignores_case: bool) -> Option<String> {
    match constraint {
        ValueConstraint::Enum(allowed) => (!allowed
            .iter()
            .any(|candidate| scalar_matches(candidate, value, ignores_case)))
        .then(|| format!("{} is not one of {}", render_scalar(value), render_value_list(&scalars_to_json(allowed)))),
        ValueConstraint::Const(expected) => (!scalar_matches(expected, value, ignores_case))
            .then(|| format!("{} does not equal {}", render_scalar(value), render_value(&scalar_to_json(expected)))),
        ValueConstraint::Pattern(pattern) => {
            let text = coerce_to_string(value)?;
            // Every pattern compiled when the store loaded, so a miss here cannot
            // happen; it is read as unknown rather than as a match or a violation.
            let compiled = compile_pattern(pattern)?;
            (!compiled.is_match(&text)).then(|| format!("{} does not match {}", quote(&text), quote(pattern)))
        }
        ValueConstraint::Minimum(bound) => numeric_failure(value, |number| number < *bound as f64)
            .map(|number| format!("{number} is less than the minimum of {bound}")),
        ValueConstraint::Maximum(bound) => numeric_failure(value, |number| number > *bound as f64)
            .map(|number| format!("{number} is greater than the maximum of {bound}")),
        ValueConstraint::ExclusiveMinimum(bound) => numeric_failure(value, |number| number <= *bound as f64)
            .map(|number| format!("{number} is less than or equal to the exclusive minimum of {bound}")),
        ValueConstraint::ExclusiveMaximum(bound) => numeric_failure(value, |number| number >= *bound as f64)
            .map(|number| format!("{number} is greater than or equal to the exclusive maximum of {bound}")),
        ValueConstraint::MinLength(bound) => length_failure(value, |length| length < *bound)
            .map(|text| format!("{} is shorter than {bound} characters", quote(text))),
        ValueConstraint::MaxLength(bound) => length_failure(value, |length| length > *bound)
            .map(|text| format!("{} is longer than {bound} characters", quote(text))),
        // Item counts are decided by `check_value` before the value is read.
        ValueConstraint::MinItems(_) | ValueConstraint::MaxItems(_) => None,
    }
}

/// A numeric bound applies to numbers and numeric strings; any other value is
/// outside its scope.
fn numeric_failure(value: &Value, is_violated: impl Fn(f64) -> bool) -> Option<String> {
    let number = coerce_to_number(value).filter(|_| !value.is_boolean())?;
    is_violated(number).then(|| coerce_to_string(value).unwrap_or_else(|| number.to_string()))
}

fn length_failure(value: &Value, is_violated: impl Fn(u64) -> bool) -> Option<String> {
    let text = value.as_str()?;
    is_violated(text.chars().count() as u64).then(|| text.to_string())
}

/// Whether a candidate scalar names the value under CloudFormation's loose
/// equality: numbers and booleans compare through their string forms, and
/// strings compare exactly unless the member is declared case-insensitive.
fn scalar_matches(candidate: &Scalar, value: &Value, ignores_case: bool) -> bool {
    let candidate = scalar_to_json(candidate);
    scalar_eq(&candidate, value)
        || ignores_case
            && candidate.as_str().zip(value.as_str()).is_some_and(|(left, right)| left.eq_ignore_ascii_case(right))
}

fn scalar_to_json(scalar: &Scalar) -> Value {
    match scalar {
        Scalar::String(text) => Value::String(text.clone()),
        Scalar::Integer(integer) => Value::from(*integer),
        Scalar::Boolean(flag) => Value::Bool(*flag),
    }
}

fn scalars_to_json(scalars: &[Scalar]) -> Vec<Value> {
    scalars.iter().map(scalar_to_json).collect()
}

/// A scalar renders as its quoted string form; a container renders as JSON-like
/// text so the message still names what was found.
fn render_scalar(value: &Value) -> String {
    match coerce_to_string(value) {
        Some(text) => quote(text),
        None => render_value(value),
    }
}

fn evaluate_condition(condition: &Condition, node: Node<'_>, scope: &MemberScope<'_>) -> Verdict {
    all_of(condition.predicates.iter().map(|predicate| evaluate_predicate(predicate, node, scope)))
}

fn evaluate_predicate(predicate: &Predicate, node: Node<'_>, scope: &MemberScope<'_>) -> Verdict {
    if node.is_unknown() {
        return Verdict::Unknown;
    }
    match predicate {
        Predicate::Properties(members) => {
            if !node.is_object() {
                return Verdict::Holds;
            }
            all_of(members.iter().map(|(name, member_condition)| match (node.member(name), member_condition) {
                (None, _) => Verdict::Holds,
                (Some(_), PropertyCondition::Absent) => Verdict::Fails,
                (Some(member), PropertyCondition::Schema(condition)) => {
                    evaluate_condition(condition, member, &scope.member(name))
                }
            }))
        }
        Predicate::Required(names) => {
            if !node.is_object() {
                return Verdict::Holds;
            }
            Verdict::from_bool(names.iter().all(|name| node.member(name).is_some()))
        }
        Predicate::Type(names) => match node.concrete() {
            Some(value) => Verdict::from_bool(names.iter().any(|name| has_type(value, *name))),
            None => Verdict::from_bool(node.container_type().is_some_and(|container| names.contains(&container))),
        },
        Predicate::Value(constraint) => check_value(constraint, node, scope.ignores_case()).verdict(),
        Predicate::AllOf(conditions) => {
            all_of(conditions.iter().map(|condition| evaluate_condition(condition, node, scope)))
        }
        Predicate::AnyOf(conditions) => {
            any_of(conditions.iter().map(|condition| evaluate_condition(condition, node, scope)))
        }
        Predicate::Not(condition) => evaluate_condition(condition, node, scope).negated(),
    }
}

/// CloudFormation's loose typing: any scalar is a string, numeric strings are
/// numbers, and `"true"`/`"false"` are booleans; containers match exactly.
fn has_type(value: &Value, name: TypeName) -> bool {
    match name {
        TypeName::String => value.is_string() || value.is_number() || value.is_boolean(),
        TypeName::Integer => type_compatible(value, "integer"),
        TypeName::Number => type_compatible(value, "number"),
        TypeName::Boolean => type_compatible(value, "boolean"),
        TypeName::Object => value.is_object(),
        TypeName::Array => value.is_array(),
    }
}

/// The condition in words for a message tail, or `None` when it states only
/// type guards.
fn render_condition(condition: &Condition) -> Option<String> {
    let clauses = condition_clauses(condition, None, "");
    (!clauses.is_empty()).then(|| clauses.join(" and "))
}

/// The condition the node satisfied, in words that name the node's own values
/// where the condition enumerates acceptable ones.
fn render_authored_condition(condition: &Condition, node: Node<'_>) -> Option<String> {
    let clauses = condition_clauses(condition, Some(node), "");
    (!clauses.is_empty()).then(|| clauses.join(" and "))
}

/// `authored` is the node a value clause may quote instead of its constraint.
fn condition_clauses(condition: &Condition, authored: Option<Node<'_>>, member_prefix: &str) -> Vec<String> {
    let described: BTreeSet<&str> = condition
        .predicates
        .iter()
        .filter_map(|predicate| match predicate {
            Predicate::Properties(members) => Some(members),
            _ => None,
        })
        .flat_map(|members| members.iter().filter(|(_, member)| describes_value(member)).map(|(name, _)| name.as_str()))
        .collect();
    let mut clauses = Vec::new();
    for predicate in &condition.predicates {
        match predicate {
            Predicate::Properties(members) => {
                for (name, member_condition) in members {
                    let member_name = format!("{member_prefix}{name}");
                    match member_condition {
                        PropertyCondition::Absent => clauses.push(format!("{} is not specified", quote(&member_name))),
                        PropertyCondition::Schema(member) => {
                            let authored_member = authored.and_then(|node| node.member(name));
                            clauses.extend(condition_clauses(member, authored_member, &format!("{member_name}.")));
                        }
                    }
                }
            }
            Predicate::Required(names) => clauses.extend(
                names
                    .iter()
                    .filter(|name| !described.contains(name.as_str()))
                    .map(|name| format!("{} is specified", quote(format!("{member_prefix}{name}")))),
            ),
            Predicate::Type(_) => {}
            Predicate::Value(constraint) => {
                let clause = match authored.and_then(Node::concrete) {
                    Some(value) => authored_value_clause(value, member_prefix),
                    None => value_clause(constraint, member_prefix),
                };
                if !clauses.contains(&clause) {
                    clauses.push(clause);
                }
            }
            Predicate::AllOf(conditions) => {
                clauses.extend(
                    conditions.iter().flat_map(|condition| condition_clauses(condition, authored, member_prefix)),
                );
            }
            Predicate::AnyOf(conditions) => {
                let alternatives: Vec<String> = conditions
                    .iter()
                    .map(|condition| condition_clauses(condition, authored, member_prefix).join(" and "))
                    .filter(|clause| !clause.is_empty())
                    .collect();
                if !alternatives.is_empty() {
                    clauses.push(format!("({})", alternatives.join(" or ")));
                }
            }
            Predicate::Not(negated) => clauses.extend(negated_clause(negated, member_prefix)),
        }
    }
    clauses
}

/// Whether a member condition says something about the member's value, so a
/// `required` clause for the same member would only repeat that it is present.
fn describes_value(member: &PropertyCondition) -> bool {
    match member {
        PropertyCondition::Absent => true,
        PropertyCondition::Schema(condition) => {
            condition.predicates.iter().any(|predicate| !matches!(predicate, Predicate::Type(_)))
        }
    }
}

/// `not` over required members reads as "none of … is specified"; any other
/// negation is spelled out.
fn negated_clause(negated: &Condition, member_prefix: &str) -> Option<String> {
    let required_alternatives: Option<Vec<&String>> = match negated.predicates.as_slice() {
        [Predicate::AnyOf(alternatives)] => alternatives
            .iter()
            .map(|alternative| match alternative.predicates.as_slice() {
                [Predicate::Required(names)] if names.len() == 1 => Some(&names[0]),
                _ => None,
            })
            .collect(),
        [Predicate::Required(names)] if names.len() == 1 => Some(vec![&names[0]]),
        _ => None,
    };
    if let Some(names) = required_alternatives {
        let named: Vec<String> = names.iter().map(|name| quote(format!("{member_prefix}{name}"))).collect();
        return Some(match named.as_slice() {
            [only] => format!("{only} is not specified"),
            _ => format!("none of [{}] is specified", named.join(", ")),
        });
    }
    let clauses = condition_clauses(negated, None, member_prefix);
    (!clauses.is_empty()).then(|| format!("not ({})", clauses.join(" and ")))
}

fn clause_subject(member_prefix: &str) -> String {
    match member_prefix.strip_suffix('.') {
        Some(member) => quote(member),
        None => "the value".to_string(),
    }
}

fn authored_value_clause(value: &Value, member_prefix: &str) -> String {
    format!("{} is {}", clause_subject(member_prefix), render_scalar(value))
}

fn value_clause(constraint: &ValueConstraint, member_prefix: &str) -> String {
    let subject = clause_subject(member_prefix);
    match constraint {
        ValueConstraint::Enum(allowed) => {
            format!("{subject} is one of {}", render_value_list(&scalars_to_json(allowed)))
        }
        ValueConstraint::Const(expected) => format!("{subject} is {}", render_value(&scalar_to_json(expected))),
        ValueConstraint::Pattern(pattern) => format!("{subject} matches {}", quote(pattern)),
        ValueConstraint::Minimum(bound) => format!("{subject} is at least {bound}"),
        ValueConstraint::Maximum(bound) => format!("{subject} is at most {bound}"),
        ValueConstraint::ExclusiveMinimum(bound) => format!("{subject} is greater than {bound}"),
        ValueConstraint::ExclusiveMaximum(bound) => format!("{subject} is less than {bound}"),
        ValueConstraint::MinLength(bound) => format!("{subject} has at least {bound} characters"),
        ValueConstraint::MaxLength(bound) => format!("{subject} has at most {bound} characters"),
        ValueConstraint::MinItems(bound) => format!("{subject} has at least {bound} items"),
        ValueConstraint::MaxItems(bound) => format!("{subject} has at most {bound} items"),
    }
}

/// The first `pattern` in the schema that no regex engine compiles, if any.
fn first_uncompilable_pattern(schema: &FragmentSchema) -> Option<&str> {
    schema.assertions.iter().find_map(assertion_uncompilable_pattern)
}

fn assertion_uncompilable_pattern(assertion: &Assertion) -> Option<&str> {
    match assertion {
        Assertion::Properties(members) => members.values().find_map(|member| match member {
            PropertyAssertion::Forbidden => None,
            PropertyAssertion::Schema(schema) => first_uncompilable_pattern(schema),
        }),
        Assertion::Required(_) | Assertion::NoneOfRequired(_) => None,
        Assertion::Value(constraint) => uncompilable_pattern(constraint),
        Assertion::AllOf(schemas) => schemas.iter().find_map(first_uncompilable_pattern),
        Assertion::Conditional { condition, then, otherwise } => {
            condition_uncompilable_pattern(condition).or_else(|| {
                [then, otherwise].into_iter().flatten().find_map(|branch| match branch {
                    Branch::Invalid => None,
                    Branch::Schema(schema) => first_uncompilable_pattern(schema),
                })
            })
        }
    }
}

fn condition_uncompilable_pattern(condition: &Condition) -> Option<&str> {
    condition.predicates.iter().find_map(|predicate| match predicate {
        Predicate::Properties(members) => members.values().find_map(|member| match member {
            PropertyCondition::Absent => None,
            PropertyCondition::Schema(condition) => condition_uncompilable_pattern(condition),
        }),
        Predicate::Required(_) | Predicate::Type(_) => None,
        Predicate::Value(constraint) => uncompilable_pattern(constraint),
        Predicate::AllOf(conditions) | Predicate::AnyOf(conditions) => {
            conditions.iter().find_map(condition_uncompilable_pattern)
        }
        Predicate::Not(condition) => condition_uncompilable_pattern(condition),
    })
}

fn uncompilable_pattern(constraint: &ValueConstraint) -> Option<&str> {
    match constraint {
        ValueConstraint::Pattern(pattern) if compile_pattern(pattern).is_none() => Some(pattern),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use data_source::embedded::EXTENSION_APPLICATIONS_BYTES;
    use serde_json::json;
    use template_model::consts::MAX_SCHEMA_SCENARIO_ASSIGNMENTS;
    use template_model::{ParseConfig, PseudoParameterOverrides};

    const DB_INSTANCE: &str = "AWS::RDS::DBInstance";
    const HEALTH_CHECK: &str = "AWS::Route53::HealthCheck";
    const TARGET_GROUP: &str = "AWS::ElasticLoadBalancingV2::TargetGroup";
    const LAMBDA_FUNCTION: &str = "AWS::Lambda::Function";
    const SPOT_FLEET: &str = "AWS::EC2::SpotFleet";
    const PROPERTIES: &[&str] = &["Properties"];
    /// The lookahead pattern of the reviewed Lambda layer fragment.
    const NOT_AWS_LAYER: &str = "^(?!arn:[a-zA-Z0-9-]+:lambda:::awslayer:)";

    /// A finding reduced to what the tests pin: rule, effective path, message,
    /// authored line, and condition scenario.
    #[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
    struct Finding {
        rule_id: String,
        path: String,
        message: String,
        line: u32,
        conditions: Vec<(String, bool)>,
    }

    fn record(owner: &str, resource_type: &str, target: &[&str], schema: Value) -> Value {
        json!({
            "owner": owner,
            "fragment": format!("aws_test/{}.json", owner.to_lowercase()),
            "sha256": "0".repeat(64),
            "resource_type": resource_type,
            "target": target,
            "schema": schema
        })
    }

    fn load(records: Vec<Value>) -> Result<TargetedExtensionStore, String> {
        let document = json!({ "extension_applications": records });
        TargetedExtensionStore::load(&serde_json::to_vec(&document).expect("the document serializes"))
    }

    fn store(records: Vec<Value>) -> TargetedExtensionStore {
        load(records).expect("the test applications load")
    }

    fn findings(store: &TargetedExtensionStore, template: &str) -> Vec<Finding> {
        findings_with_parameters(store, template, &[])
    }

    fn findings_with_parameters(
        store: &TargetedExtensionStore,
        template: &str,
        parameters: &[(&str, &str)],
    ) -> Vec<Finding> {
        findings_and_budget_state(store, template, parameters).0
    }

    #[derive(Debug, Default, PartialEq, Eq)]
    struct BudgetState {
        schema_scenario_assignments_exhausted: bool,
        analysis_incomplete: bool,
    }

    fn findings_and_budget_state(
        store: &TargetedExtensionStore,
        template: &str,
        parameters: &[(&str, &str)],
    ) -> (Vec<Finding>, BudgetState) {
        let config = ParseConfig {
            parameters: parameters.iter().map(|(name, value)| (name.to_string(), value.to_string())).collect(),
            pseudo_parameters: PseudoParameterOverrides::default(),
        };
        let model = Arc::new(SemanticModel::parse(template.as_bytes(), config).expect("the template parses").model);
        let mut diagnostics = Vec::new();
        let mut resource_ids: Vec<&String> = model.resources.keys().collect();
        resource_ids.sort();
        for rid in resource_ids {
            store.validate_resource(&mut diagnostics, &model, rid);
        }
        let mut findings: Vec<Finding> = diagnostics
            .iter()
            .map(|diagnostic| {
                let mut conditions: Vec<(String, bool)> = diagnostic
                    .condition_scenario
                    .iter()
                    .flatten()
                    .map(|(name, value)| (name.clone(), *value))
                    .collect();
                conditions.sort();
                Finding {
                    rule_id: diagnostic.rule_id.clone(),
                    path: diagnostic.property_path.clone().unwrap_or_default(),
                    message: diagnostic.message.clone(),
                    line: diagnostic.location.map(|span| span.start_line).unwrap_or_default(),
                    conditions,
                }
            })
            .collect();
        findings.sort();
        let budget_state = BudgetState {
            schema_scenario_assignments_exhausted: model
                .exhausted_budget_kinds()
                .contains(&BudgetKind::SchemaScenarioAssignments),
            analysis_incomplete: model.budget_analysis_incomplete(),
        };
        (findings, budget_state)
    }

    fn finding(rule_id: &str, path: &str, message: &str, line: u32, conditions: &[(&str, bool)]) -> Finding {
        Finding {
            rule_id: rule_id.to_string(),
            path: path.to_string(),
            message: message.to_string(),
            line,
            conditions: conditions.iter().map(|(name, value)| (name.to_string(), *value)).collect(),
        }
    }

    fn engine_version_schema() -> Value {
        json!({
            "allOf": [
                {
                    "if": { "properties": { "Engine": { "type": "string" } }, "required": ["Engine"] },
                    "then": { "properties": { "Engine": { "enum": ["mysql", "postgres"] } } }
                },
                {
                    "if": {
                        "properties": { "Engine": { "const": "mysql" }, "EngineVersion": { "type": ["string", "number"] } },
                        "required": ["Engine", "EngineVersion"]
                    },
                    "then": { "properties": { "EngineVersion": { "enum": ["5.7", "8.0"] } } }
                }
            ]
        })
    }

    fn kms_storage_encrypted_schema() -> Value {
        json!({
            "if": {
                "allOf": [
                    { "properties": { "Engine": { "pattern": "^(?!custom-).*$", "type": "string" } }, "required": ["KmsKeyId", "Engine"], "type": "object" },
                    { "not": { "anyOf": [{ "required": ["SourceDBInstanceIdentifier"] }, { "required": ["SourceDbiResourceId"] }] } }
                ]
            },
            "then": { "properties": { "StorageEncrypted": { "enum": ["true", "True", true] } }, "required": ["StorageEncrypted"] }
        })
    }

    fn cluster_member_backup_retention_schema() -> Value {
        json!({
            "allOf": [
                {
                    "if": { "required": ["DBClusterIdentifier"], "type": "object" },
                    "then": { "properties": { "BackupRetentionPeriod": false } }
                },
                {
                    "if": {
                        "properties": {
                            "DBClusterIdentifier": false,
                            "Engine": { "pattern": "^(?!aurora).*$", "type": "string" },
                            "SourceDBInstanceIdentifier": false
                        },
                        "required": ["Engine"],
                        "type": "object"
                    },
                    "then": { "properties": { "BackupRetentionPeriod": { "maximum": 35 } } }
                }
            ]
        })
    }

    fn health_check_type_schema() -> Value {
        json!({
            "if": { "properties": { "Type": { "const": "CLOUDWATCH_METRIC" } }, "type": "object" },
            "then": { "required": ["AlarmIdentifier"] }
        })
    }

    fn geneve_port_schema() -> Value {
        json!({
            "if": { "properties": { "Protocol": { "type": "string" } }, "required": ["Protocol"] },
            "then": { "allOf": [{
                "if": { "properties": { "Port": { "type": ["string", "integer"] }, "Protocol": { "enum": ["GENEVE"] } }, "required": ["Protocol"] },
                "then": { "properties": { "Port": { "enum": [6081, "6081"] } } }
            }] }
        })
    }

    fn db_instance_store() -> TargetedExtensionStore {
        store(vec![
            record("E3691", DB_INSTANCE, PROPERTIES, engine_version_schema()),
            record("E3720", DB_INSTANCE, PROPERTIES, kms_storage_encrypted_schema()),
        ])
    }

    /// A second owner that reads `KmsKeyId` and `StorageEncrypted` only.
    fn kms_requires_encryption_schema() -> Value {
        json!({ "if": { "required": ["KmsKeyId"] }, "then": { "required": ["StorageEncrypted"] } })
    }

    fn db_instance_template(properties: &str) -> String {
        format!(
            "Parameters:\n  Password:\n    Type: String\n  EngineParam:\n    Type: String\n  Group:\n    Type: String\n\
             Resources:\n  Db:\n    Type: AWS::RDS::DBInstance\n    Properties:\n{properties}"
        )
    }

    #[test]
    fn literal_violation_reports_at_the_asserted_member_with_the_condition_in_words() {
        let template = db_instance_template("      Engine: mysql\n      EngineVersion: 1.2.3\n");

        let found = findings(&db_instance_store(), &template);

        assert_eq!(
            found,
            vec![finding(
                "E3691",
                "Properties.EngineVersion",
                "'1.2.3' is not one of ['5.7', '8.0'] when 'Engine' is 'mysql' and 'EngineVersion' is specified",
                13,
                &[],
            )]
        );
    }

    #[test]
    fn an_unrelated_dynamic_sibling_does_not_suppress_a_finding() {
        let template = db_instance_template(
            "      Engine: mysql\n      EngineVersion: 1.2.3\n      MasterUserPassword: !Ref Password\n      \
             DBSubnetGroupName: !Ref Group\n",
        );

        let found = findings(&db_instance_store(), &template);

        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].path, "Properties.EngineVersion");
        assert_eq!(found[0].line, 13);
    }

    #[test]
    fn a_dynamic_condition_member_silences_only_the_fragments_that_read_it() {
        let store = store(vec![
            record("E3691", DB_INSTANCE, PROPERTIES, engine_version_schema()),
            record("E3720", DB_INSTANCE, PROPERTIES, kms_requires_encryption_schema()),
        ]);
        let template = db_instance_template(
            "      Engine: !Ref EngineParam\n      EngineVersion: 1.2.3\n      KmsKeyId: some-key\n",
        );

        let found = findings(&store, &template);

        assert_eq!(
            found,
            vec![finding(
                "E3720",
                "Properties",
                "'StorageEncrypted' is a required property when 'KmsKeyId' is specified",
                11,
                &[]
            )],
            "the engine fragment is unknown, the one that does not read Engine still fails"
        );
    }

    #[test]
    fn an_unrelated_conditional_sibling_neither_multiplies_nor_tags_a_finding() {
        let template = "Parameters:\n  Env:\n    Type: String\nConditions:\n  Prod: !Equals [!Ref Env, prod]\nResources:\n  Db:\n    \
                        Type: AWS::RDS::DBInstance\n    Properties:\n      Engine: mysql\n      EngineVersion: 1.2.3\n      \
                        DeletionProtection: !If [Prod, true, false]\n      MultiAZ: !If [Prod, true, !Ref AWS::NoValue]\n";

        assert_eq!(
            findings(&db_instance_store(), template),
            vec![finding(
                "E3691",
                "Properties.EngineVersion",
                "'1.2.3' is not one of ['5.7', '8.0'] when 'Engine' is 'mysql' and 'EngineVersion' is specified",
                11,
                &[],
            )],
            "conditions the fragment does not read must not appear in the finding or duplicate it"
        );
    }

    /// A literal-only assertion on `EngineVersion` beside a conditional one
    /// that reads only `Tags`.
    fn independent_assertions_schema() -> Value {
        json!({
            "allOf": [
                { "properties": { "EngineVersion": { "enum": ["8.0"] } } },
                { "if": { "required": ["Tags"] }, "then": { "required": ["StorageType"] } }
            ]
        })
    }

    const ENGINE_VERSION_FINDING: &str = "'1.2.3' is not one of ['8.0']";
    const CLOUDFRONT_FORWARD_PATH: &str =
        "Properties.DistributionConfig.DefaultCacheBehavior.ForwardedValues.Cookies.Forward";
    const CLOUDFRONT_FORWARD_FINDING: &str =
        "'bogus' is not one of ['all', 'none', 'whitelist'] when 'CachePolicyId' is not specified";

    #[test]
    fn a_literal_violation_beside_an_unrelated_conditional_assertion_is_reported_once_without_a_witness() {
        let store = store(vec![record("E3691", DB_INSTANCE, PROPERTIES, independent_assertions_schema())]);
        let template = "Parameters:\n  Env:\n    Type: String\nConditions:\n  Prod: !Equals [!Ref Env, prod]\nResources:\n  Db:\n    \
                        Type: AWS::RDS::DBInstance\n    Properties:\n      EngineVersion: 1.2.3\n      StorageType: gp3\n      \
                        Tags: !If [Prod, [{ Key: team, Value: data }], !Ref AWS::NoValue]\n";

        assert_eq!(
            findings(&store, template),
            vec![finding("E3691", "Properties.EngineVersion", ENGINE_VERSION_FINDING, 10, &[])],
            "the conditions of a member the failed assertion does not read must not tag or repeat it"
        );
    }

    #[test]
    fn a_conditional_assertion_keeps_the_witness_of_its_own_members() {
        let store = store(vec![record("E3691", DB_INSTANCE, PROPERTIES, independent_assertions_schema())]);
        let template = "Parameters:\n  Env:\n    Type: String\nConditions:\n  Prod: !Equals [!Ref Env, prod]\nResources:\n  Db:\n    \
                        Type: AWS::RDS::DBInstance\n    Properties:\n      EngineVersion: 1.2.3\n      \
                        Tags: !If [Prod, [{ Key: team, Value: data }], !Ref AWS::NoValue]\n";

        assert_eq!(
            findings(&store, template),
            vec![
                finding(
                    "E3691",
                    "Properties",
                    "'StorageType' is a required property when 'Tags' is specified",
                    9,
                    &[("Prod", true)]
                ),
                finding("E3691", "Properties.EngineVersion", ENGINE_VERSION_FINDING, 10, &[]),
            ],
            "the conditional fails only where its own member is present"
        );
    }

    #[test]
    fn an_assertion_past_the_scenario_budget_does_not_suppress_an_unrelated_literal_violation() {
        let store = store(vec![record("E3691", DB_INSTANCE, PROPERTIES, independent_assertions_schema())]);
        let independent_conditions = MAX_SCHEMA_SCENARIO_ASSIGNMENTS.ilog2() as usize + 1;
        let parameters: String =
            (0..independent_conditions).map(|index| format!("  Choice{index}:\n    Type: String\n")).collect();
        let conditions: String = (0..independent_conditions)
            .map(|index| format!("  Has{index}: !Equals [!Ref Choice{index}, 'yes']\n"))
            .collect();
        let tags: String = (0..independent_conditions)
            .map(|index| format!("        - !If [Has{index}, {{ Key: k{index}, Value: v }}, !Ref AWS::NoValue]\n"))
            .collect();
        let template = format!(
            "Parameters:\n{parameters}Conditions:\n{conditions}Resources:\n  Db:\n    Type: AWS::RDS::DBInstance\n    \
             Properties:\n      EngineVersion: 1.2.3\n      Tags:\n{tags}"
        );
        let engine_version_line = 3 * independent_conditions as u32 + 7;

        assert_eq!(
            findings(&store, &template),
            vec![finding("E3691", "Properties.EngineVersion", ENGINE_VERSION_FINDING, engine_version_line, &[])],
            "only the assertion whose worlds cannot all be enumerated goes unjudged"
        );
    }

    #[test]
    fn an_unselected_branch_cannot_exhaust_the_selected_branch_budget() {
        let store = store(vec![record(
            "E3691",
            DB_INSTANCE,
            PROPERTIES,
            json!({
                "if": { "required": ["Selector"] },
                "then": { "properties": { "Checked": { "enum": ["ok"] } } },
                "else": { "properties": { "Unused": { "properties": { "Nested": { "minItems": 1 } } } } }
            }),
        )]);
        let independent_conditions = MAX_SCHEMA_SCENARIO_ASSIGNMENTS.ilog2() as usize + 1;
        let parameters: String =
            (0..independent_conditions).map(|index| format!("  Choice{index}:\n    Type: String\n")).collect();
        let conditions: String = (0..independent_conditions)
            .map(|index| format!("  Use{index}: !Equals [!Ref Choice{index}, enabled]\n"))
            .collect();
        let nested: String = (0..independent_conditions)
            .map(|index| format!("          - !If [Use{index}, value{index}, !Ref AWS::NoValue]\n"))
            .collect();
        let template = format!(
            "Parameters:\n{parameters}Conditions:\n{conditions}Resources:\n  Db:\n    Type: AWS::RDS::DBInstance\n    \
             Properties:\n      Selector: selected\n      Checked: bad\n      Unused:\n        Nested:\n{nested}"
        );
        let checked_line = 3 * independent_conditions as u32 + 8;

        let (found, budget_state) = findings_and_budget_state(&store, &template, &[]);

        assert_eq!(
            found,
            vec![finding(
                "E3691",
                "Properties.Checked",
                "'bad' is not one of ['ok'] when 'Selector' is specified",
                checked_line,
                &[],
            )]
        );
        assert_eq!(
            budget_state,
            BudgetState::default(),
            "an unselected branch must not spend the assertion's scenario budget"
        );
    }

    #[test]
    fn a_deployment_decided_predicate_does_not_select_or_budget_a_branch() {
        let store = store(vec![record(
            "E3691",
            DB_INSTANCE,
            PROPERTIES,
            json!({
                "if": {
                    "properties": {
                        "Selection": {
                            "properties": { "Selector": { "const": "selected" } },
                            "required": ["Selector"]
                        }
                    },
                    "required": ["Selection"]
                },
                "then": { "properties": { "Noisy": { "minItems": 10 } } },
                "else": { "properties": { "Checked": { "enum": ["ok"] } } }
            }),
        )]);
        let at_limit_condition_count = MAX_SCHEMA_SCENARIO_ASSIGNMENTS.ilog2() as usize;
        let over_limit_condition_count = at_limit_condition_count + 1;
        let template = |parameter_constraint: &str, condition_count: usize| {
            let choice_parameters: String =
                (0..condition_count).map(|index| format!("  Choice{index}:\n    Type: String\n")).collect();
            let conditions: String = (0..condition_count)
                .map(|index| format!("  Use{index}: !Equals [!Ref Choice{index}, enabled]\n"))
                .collect();
            let noisy_items: String = (0..condition_count)
                .map(|index| format!("        - !If [Use{index}, value{index}, !Ref AWS::NoValue]\n"))
                .collect();
            format!(
                "Parameters:\n  SelectorValue:\n    Type: String\n    {parameter_constraint}\n{choice_parameters}Conditions:\n{conditions}Resources:\n  Db:\n    Type: AWS::RDS::DBInstance\n    Properties:\n      Selection:\n        Selector: !Ref SelectorValue\n      Checked: bad\n      Noisy:\n{noisy_items}"
            )
        };

        for parameter_constraint in ["Default: selected", "AllowedValues: [selected]"] {
            let template = template(parameter_constraint, over_limit_condition_count);
            let (found, budget_state) = findings_and_budget_state(&store, &template, &[]);

            assert!(found.is_empty(), "{parameter_constraint} is not the deployment value: {found:?}");
            assert_eq!(
                budget_state,
                BudgetState::default(),
                "an unknown predicate must not expand either branch for {parameter_constraint}"
            );
        }

        let over_limit_template = template("Default: selected", over_limit_condition_count);
        let (found, budget_state) =
            findings_and_budget_state(&store, &over_limit_template, &[("SelectorValue", "fallback")]);
        assert_eq!(found.len(), 1, "the explicit fallback override selects the checked branch: {found:?}");
        assert_eq!(found[0].path, "Properties.Checked");
        assert!(found[0].conditions.is_empty());
        assert_eq!(budget_state, BudgetState::default());

        let at_limit_template = template("Default: selected", at_limit_condition_count);
        let (found, budget_state) =
            findings_and_budget_state(&store, &at_limit_template, &[("SelectorValue", "selected")]);
        assert_eq!(
            found.len(),
            MAX_SCHEMA_SCENARIO_ASSIGNMENTS,
            "every selected-branch assignment at the limit must be evaluated"
        );
        assert!(found.iter().all(|finding| finding.path == "Properties.Noisy"));
        assert_eq!(budget_state, BudgetState::default());

        let (found, budget_state) =
            findings_and_budget_state(&store, &over_limit_template, &[("SelectorValue", "selected")]);
        assert!(found.is_empty(), "the selected branch is left unjudged after its budget is exhausted: {found:?}");
        assert_eq!(
            budget_state,
            BudgetState { schema_scenario_assignments_exhausted: true, analysis_incomplete: true },
            "the 257th selected-branch assignment must record incomplete analysis"
        );
    }

    #[test]
    fn a_nested_conditional_sibling_does_not_tag_a_literal_leaf_violation() {
        let template = "Parameters:\n  Env:\n    Type: String\nConditions:\n  IncludeHeader: !Equals [!Ref Env, prod]\nResources:\n  Distribution:\n    Type: AWS::CloudFront::Distribution\n    Properties:\n      DistributionConfig:\n        DefaultCacheBehavior:\n          ForwardedValues:\n            Headers:\n              - !If [IncludeHeader, Authorization, !Ref AWS::NoValue]\n            Cookies:\n              Forward: bogus\n";

        assert_eq!(
            findings(&embedded_store(), template),
            vec![finding("E3722", CLOUDFRONT_FORWARD_PATH, CLOUDFRONT_FORWARD_FINDING, 16, &[])],
            "a condition below an unread sibling must not become the violation's witness"
        );
    }

    #[test]
    fn nested_conditional_siblings_cannot_replace_a_literal_leaf_violation_with_budget_exhaustion() {
        let independent_conditions = MAX_SCHEMA_SCENARIO_ASSIGNMENTS.ilog2() as usize + 1;
        let parameters: String =
            (0..independent_conditions).map(|index| format!("  Choice{index}:\n    Type: String\n")).collect();
        let conditions: String = (0..independent_conditions)
            .map(|index| format!("  IncludeHeader{index}: !Equals [!Ref Choice{index}, enabled]\n"))
            .collect();
        let headers: String = (0..independent_conditions)
            .map(|index| format!("              - !If [IncludeHeader{index}, Header{index}, !Ref AWS::NoValue]\n"))
            .collect();
        let template = format!(
            "Parameters:\n{parameters}Conditions:\n{conditions}Resources:\n  Distribution:\n    Type: \
             AWS::CloudFront::Distribution\n    Properties:\n      DistributionConfig:\n        DefaultCacheBehavior:\n          \
             ForwardedValues:\n            Headers:\n{headers}            Cookies:\n              Forward: bogus\n"
        );
        let forward_line = 3 * independent_conditions as u32 + 21;

        let (found, budget_state) = findings_and_budget_state(&embedded_store(), &template, &[]);

        assert_eq!(
            found,
            vec![finding("E3722", CLOUDFRONT_FORWARD_PATH, CLOUDFRONT_FORWARD_FINDING, forward_line, &[])]
        );
        assert_eq!(
            budget_state,
            BudgetState::default(),
            "unread nested siblings must not spend the assertion's scenario budget"
        );
    }

    #[test]
    fn a_schema_condition_and_its_selected_branch_keep_their_leaf_witnesses() {
        let template = "Parameters:\n  Env:\n    Type: String\nConditions:\n  UsePolicy: !Equals [!Ref Env, policy]\n  UseInvalidForward: !Equals [!Ref Env, invalid]\nResources:\n  Distribution:\n    Type: AWS::CloudFront::Distribution\n    Properties:\n      DistributionConfig:\n        DefaultCacheBehavior:\n          CachePolicyId: !If [UsePolicy, policy-id, !Ref AWS::NoValue]\n          ForwardedValues:\n            Cookies:\n              Forward: !If [UseInvalidForward, bogus, none]\n";

        assert_eq!(
            findings(&embedded_store(), template),
            vec![finding(
                "E3722",
                CLOUDFRONT_FORWARD_PATH,
                CLOUDFRONT_FORWARD_FINDING,
                16,
                &[("UseInvalidForward", true), ("UsePolicy", false)],
            )]
        );
    }

    #[test]
    fn a_nested_leaf_decided_by_the_deployment_remains_unknown() {
        let template = "Parameters:\n  ForwardMode:\n    Type: String\nResources:\n  Distribution:\n    Type: AWS::CloudFront::Distribution\n    Properties:\n      DistributionConfig:\n        DefaultCacheBehavior:\n          ForwardedValues:\n            Cookies:\n              Forward: !Ref ForwardMode\n";
        let store = embedded_store();

        assert_eq!(findings(&store, template), Vec::new());
        assert_eq!(
            findings_with_parameters(&store, template, &[("ForwardMode", "bogus")]),
            vec![finding("E3722", CLOUDFRONT_FORWARD_PATH, CLOUDFRONT_FORWARD_FINDING, 12, &[])]
        );
    }

    /// A literal `EngineVersion` beside `Tags`, which only the `Prod` deployment holds.
    const LITERAL_BESIDE_CONDITIONAL_MEMBER: &str = "Parameters:\n  Env:\n    Type: String\nConditions:\n  \
                                                     Prod: !Equals [!Ref Env, prod]\nResources:\n  Db:\n    \
                                                     Type: AWS::RDS::DBInstance\n    Properties:\n      \
                                                     EngineVersion: 1.2.3\n      Tags: !If\n        - Prod\n        \
                                                     - [{ Key: team, Value: data }]\n        - !Ref AWS::NoValue\n";

    #[test]
    fn each_member_of_one_properties_assertion_keeps_only_its_own_witness() {
        let store = store(vec![record(
            "E3691",
            DB_INSTANCE,
            PROPERTIES,
            json!({ "properties": { "EngineVersion": { "enum": ["8.0"] }, "Tags": { "minItems": 5 } } }),
        )]);

        assert_eq!(
            findings(&store, LITERAL_BESIDE_CONDITIONAL_MEMBER),
            vec![
                finding("E3691", "Properties.EngineVersion", ENGINE_VERSION_FINDING, 10, &[]),
                finding(
                    "E3691",
                    "Properties.Tags",
                    "the list has 1 items, fewer than the minimum of 5",
                    13,
                    &[("Prod", true)]
                ),
            ]
        );
    }

    #[test]
    fn each_name_of_one_required_assertion_keeps_only_its_own_witness() {
        let store =
            store(vec![record("E3691", DB_INSTANCE, PROPERTIES, json!({ "required": ["StorageType", "Tags"] }))]);

        assert_eq!(
            findings(&store, LITERAL_BESIDE_CONDITIONAL_MEMBER),
            vec![
                finding("E3691", "Properties", "'StorageType' is a required property", 9, &[]),
                finding("E3691", "Properties", "'Tags' is a required property", 9, &[("Prod", false)]),
            ]
        );
    }

    #[test]
    fn each_set_of_one_exclusivity_assertion_keeps_only_its_own_witness() {
        let store = store(vec![record(
            "E3691",
            DB_INSTANCE,
            PROPERTIES,
            json!({ "not": { "anyOf": [{ "required": ["EngineVersion"] }, { "required": ["Tags"] }] } }),
        )]);

        assert_eq!(
            findings(&store, LITERAL_BESIDE_CONDITIONAL_MEMBER),
            vec![
                finding("E3691", "Properties.EngineVersion", "'EngineVersion' is not allowed", 10, &[]),
                finding("E3691", "Properties.Tags", "'Tags' is not allowed", 13, &[("Prod", true)]),
            ]
        );
    }

    #[test]
    fn a_member_derived_from_a_parameter_default_is_judged_only_once_a_caller_fixes_it() {
        let template = "Parameters:\n  Version:\n    Type: String\n    Default: 1.2.3\nResources:\n  Db:\n    Type: AWS::RDS::DBInstance\n    \
                        Properties:\n      Engine: mysql\n      EngineVersion: !Ref Version\n";
        let store = db_instance_store();

        assert_eq!(findings(&store, template), Vec::new(), "a Default is not the deployment value");
        assert_eq!(
            findings_with_parameters(&store, template, &[("Version", "1.2.3")]),
            vec![finding(
                "E3691",
                "Properties.EngineVersion",
                "'1.2.3' is not one of ['5.7', '8.0'] when 'Engine' is 'mysql' and 'EngineVersion' is specified",
                10,
                &[],
            )],
            "an explicit override is the deployment value"
        );
        assert_eq!(findings_with_parameters(&store, template, &[("Version", "8.0")]), Vec::new());
    }

    #[test]
    fn a_member_derived_from_allowed_values_is_judged_only_once_a_caller_fixes_it() {
        let template = "Parameters:\n  Version:\n    Type: String\n    AllowedValues: [1.2.3, 8.0]\nResources:\n  Db:\n    \
                        Type: AWS::RDS::DBInstance\n    Properties:\n      Engine: mysql\n      EngineVersion: !Ref Version\n";
        let single_candidate = "Parameters:\n  Version:\n    Type: String\n    AllowedValues: [1.2.3]\nResources:\n  Db:\n    \
                                Type: AWS::RDS::DBInstance\n    Properties:\n      Engine: mysql\n      EngineVersion: !Ref Version\n";
        let store = db_instance_store();

        assert_eq!(findings(&store, template), Vec::new(), "a candidate list is not the deployment value");
        assert_eq!(findings(&store, single_candidate), Vec::new(), "nor is a single candidate");
        assert_eq!(
            findings_with_parameters(&store, template, &[("Version", "1.2.3")]).len(),
            1,
            "an explicit override is judged even when it is one of the candidates"
        );
    }

    #[test]
    fn a_value_instance_derived_from_allowed_values_is_judged_only_once_a_caller_fixes_it() {
        let store = store(vec![record(
            "E3716",
            "AWS::EC2::VPNGateway",
            &["Properties", "Type"],
            json!({ "enum": ["ipsec.1"] }),
        )]);
        let template = "Parameters:\n  GatewayType:\n    Type: String\n    AllowedValues: [ipsec.1, bogus]\nResources:\n  Gateway:\n    \
                        Type: AWS::EC2::VPNGateway\n    Properties:\n      Type: !Ref GatewayType\n";
        let literal = "Resources:\n  Gateway:\n    Type: AWS::EC2::VPNGateway\n    Properties:\n      Type: bogus\n";

        assert_eq!(findings(&store, template), Vec::new(), "a candidate list is not the deployment value");
        assert_eq!(
            findings_with_parameters(&store, template, &[("GatewayType", "bogus")]),
            vec![finding("E3716", "Properties.Type", "'bogus' is not one of ['ipsec.1']", 9, &[])]
        );
        assert_eq!(
            findings(&store, literal),
            vec![finding("E3716", "Properties.Type", "'bogus' is not one of ['ipsec.1']", 5, &[])],
            "a literal is judged as authored"
        );
    }

    #[test]
    fn a_pseudo_parameter_value_is_not_judged_at_either_read_site() {
        let member = db_instance_template("      Engine: mysql\n      EngineVersion: !Ref AWS::Region\n");
        let value_store = store(vec![record(
            "E3716",
            "AWS::EC2::VPNGateway",
            &["Properties", "Type"],
            json!({ "enum": ["ipsec.1"] }),
        )]);
        let value =
            "Resources:\n  Gateway:\n    Type: AWS::EC2::VPNGateway\n    Properties:\n      Type: !Ref AWS::Region\n";

        assert_eq!(findings(&db_instance_store(), &member), Vec::new(), "a pseudo parameter is decided at deployment");
        assert_eq!(findings(&value_store, value), Vec::new());
    }

    #[test]
    fn a_member_missing_from_one_properties_branch_is_absent_there() {
        let store = store(vec![record("E3719", DB_INSTANCE, PROPERTIES, cluster_member_backup_retention_schema())]);
        let template = "Parameters:\n  Env:\n    Type: String\nConditions:\n  IsCluster: !Equals [!Ref Env, cluster]\nResources:\n  Db:\n    \
                        Type: AWS::RDS::DBInstance\n    Properties: !If\n      - IsCluster\n      - { Engine: aurora-mysql, DBClusterIdentifier: cluster }\n      \
                        - { Engine: mysql, BackupRetentionPeriod: 40 }\n";

        assert_eq!(
            findings(&store, template),
            vec![finding(
                "E3719",
                "Properties.BackupRetentionPeriod",
                "40 is greater than the maximum of 35 when 'DBClusterIdentifier' is not specified and 'Engine' \
                 matches '^(?!aurora).*$' and 'SourceDBInstanceIdentifier' is not specified",
                12,
                &[("IsCluster", false)],
            )],
            "the forbidden member is absent in the cluster branch; the maximum applies in the other"
        );
    }

    #[test]
    fn a_member_missing_from_one_nested_container_branch_is_absent_there() {
        let store = store(vec![record(
            "E3661",
            HEALTH_CHECK,
            &["Properties", "HealthCheckConfig"],
            health_check_type_schema(),
        )]);
        let template = "Parameters:\n  Env:\n    Type: String\nConditions:\n  HasAlarm: !Equals [!Ref Env, prod]\nResources:\n  Check:\n    \
                        Type: AWS::Route53::HealthCheck\n    Properties:\n      HealthCheckConfig: !If\n        - HasAlarm\n        \
                        - { Type: CLOUDWATCH_METRIC, AlarmIdentifier: { Name: alarm, Region: us-east-1 } }\n        \
                        - { Type: CLOUDWATCH_METRIC }\n";

        assert_eq!(
            findings(&store, template),
            vec![finding(
                "E3661",
                "Properties.HealthCheckConfig",
                "'AlarmIdentifier' is a required property when 'Type' is 'CLOUDWATCH_METRIC'",
                13,
                &[("HasAlarm", false)],
            )],
            "required fires only in the branch that lacks the member"
        );
    }

    fn forward_enum_schema() -> Value {
        json!({
            "if": { "required": ["CachePolicyId"] },
            "then": true,
            "else": { "properties": { "ForwardedValues": { "properties": { "Cookies": { "properties": {
                "Forward": { "enum": ["all", "none", "whitelist"] }
            } } } } } }
        })
    }

    fn distribution_template(cache_behavior: &str) -> String {
        format!(
            "Parameters:\n  QueryString:\n    Type: String\n    AllowedValues: ['true', 'false']\n  Cookies:\n    Type: String\n\
             Resources:\n  Other:\n    Type: AWS::S3::Bucket\n  Cdn:\n    Type: AWS::CloudFront::Distribution\n    Properties:\n      \
             DistributionConfig:\n        Enabled: true\n        DefaultCacheBehavior:\n{cache_behavior}"
        )
    }

    const FORWARD_FINDING: &str =
        "'bogus' is not one of ['all', 'none', 'whitelist'] when 'CachePolicyId' is not specified";

    #[test]
    fn a_deployment_decided_sibling_leaves_a_literal_leaf_judged() {
        let store = store(vec![record(
            "E3722",
            "AWS::CloudFront::Distribution",
            &["Properties", "DistributionConfig", "DefaultCacheBehavior"],
            forward_enum_schema(),
        )]);
        let siblings = [
            ("a parameter", "QueryString: !Ref QueryString"),
            ("a pseudo parameter", "QueryString: !Ref AWS::Region"),
            ("an attribute", "QueryString: !GetAtt Other.Arn"),
            ("a parameter in a cousin", "Headers: [!Ref Cookies]"),
        ];

        for (sibling, authored) in siblings {
            let template = distribution_template(&format!(
                "          TargetOriginId: origin\n          ViewerProtocolPolicy: allow-all\n          \
                 ForwardedValues:\n            {authored}\n            Cookies:\n              Forward: bogus\n"
            ));
            assert_eq!(
                findings(&store, &template),
                vec![finding(
                    "E3722",
                    "Properties.DistributionConfig.DefaultCacheBehavior.ForwardedValues.Cookies.Forward",
                    FORWARD_FINDING,
                    21,
                    &[],
                )],
                "{sibling} beside the checked leaf must not silence it"
            );
        }
    }

    #[test]
    fn a_deployment_decided_leaf_or_container_silences_the_checks_that_read_it() {
        let store = store(vec![record(
            "E3722",
            "AWS::CloudFront::Distribution",
            &["Properties", "DistributionConfig", "DefaultCacheBehavior"],
            forward_enum_schema(),
        )]);
        let dynamic = [
            ("the leaf", "Cookies:\n              Forward: !Ref Cookies"),
            ("the leaf through a pseudo parameter", "Cookies:\n              Forward: !Ref AWS::Region"),
            ("the object holding the leaf", "Cookies: !Ref Cookies"),
            ("the leaf through an intrinsic", "Cookies:\n              Forward: !Sub '${Cookies}'"),
        ];

        for (what, authored) in dynamic {
            let template = distribution_template(&format!(
                "          TargetOriginId: origin\n          ViewerProtocolPolicy: allow-all\n          \
                 ForwardedValues:\n            QueryString: false\n            {authored}\n"
            ));
            assert_eq!(findings(&store, &template), Vec::new(), "{what} is decided at deployment");
        }
    }

    #[test]
    fn a_deployment_decided_list_item_leaves_its_literal_neighbours_judged() {
        let store = store(vec![record(
            "E3716",
            LAMBDA_FUNCTION,
            &["Properties", "Layers", "*"],
            json!({ "pattern": NOT_AWS_LAYER }),
        )]);
        let template = "Parameters:\n  Layer:\n    Type: String\nResources:\n  Fn:\n    Type: AWS::Lambda::Function\n    Properties:\n      \
                        Layers:\n        - !Ref Layer\n        - arn:aws:lambda:::awslayer:Base\n        - !Sub 'arn:${AWS::Partition}:lambda:::awslayer:Sub'\n";

        assert_eq!(
            findings(&store, template),
            vec![finding(
                "E3716",
                "Properties.Layers.1",
                &format!("'arn:aws:lambda:::awslayer:Base' does not match '{NOT_AWS_LAYER}'"),
                10,
                &[],
            )]
        );
    }

    const VERSION_FINDING: &str =
        "'1.2.3' is not one of ['5.7', '8.0'] when 'Engine' is 'mysql' and 'EngineVersion' is specified";

    fn selected_version_template(engine_version: &str) -> String {
        format!(
            "Parameters:\n  Version:\n    Type: String\n    Default: 1.2.3\n  Position:\n    Type: Number\n    Default: 0\n  \
             Env:\n    Type: String\nConditions:\n  Prod: !Equals [!Ref Env, prod]\nResources:\n  Db:\n    \
             Type: AWS::RDS::DBInstance\n    Properties:\n      Engine: mysql\n      EngineVersion: {engine_version}\n"
        )
    }

    #[test]
    fn a_member_an_intrinsic_produces_from_a_parameter_is_judged_only_once_a_caller_fixes_it() {
        let store = db_instance_store();
        let produced = [
            ("selected", "!Select [0, [!Ref Version, '8.0']]"),
            ("selected in one branch", "!If [Prod, !Select [0, [!Ref Version, '8.0']], '8.0']"),
            ("selected from a substitution", "!Select [0, [!Sub '${Version}', '8.0']]"),
            ("selected twice", "!Select [0, [!Select [0, [!Ref Version, '8.0']], '8.0']]"),
            ("selected inside a join", "!Join ['', [!Select [0, [!Ref Version, '8.0']]]]"),
            ("selected inside a substitution", "!Sub ['${Picked}', { Picked: !Select [0, [!Ref Version, '8.0']] }]"),
            ("selected from a split parameter", "!Select [0, !Split [',', !Ref Version]]"),
            ("selected at a position a parameter gives", "!Select [!Ref Position, [1.2.3, '8.0']]"),
            ("selected from a pseudo parameter", "!Select [0, [!Ref AWS::Region, '8.0']]"),
            ("selected from beside a parameter item", "!Select [1, [!Ref Version, 1.2.3]]"),
            ("joined", "!Join ['', [!Ref Version]]"),
        ];

        for (how, engine_version) in produced {
            assert_eq!(
                findings(&store, &selected_version_template(engine_version)),
                Vec::new(),
                "a version {how} is decided at deployment"
            );
        }
        assert_eq!(
            findings_with_parameters(&store, &selected_version_template(produced[0].1), &[("Version", "1.2.3")]),
            vec![finding("E3691", "Properties.EngineVersion", VERSION_FINDING, 17, &[])],
            "an explicit override is the deployment value"
        );
        assert_eq!(
            findings_with_parameters(&store, &selected_version_template(produced[1].1), &[("Version", "1.2.3")]),
            vec![finding("E3691", "Properties.EngineVersion", VERSION_FINDING, 17, &[("Prod", true)])],
            "and only in the deployment that selects it"
        );
        assert_eq!(
            findings(&store, &selected_version_template("!Select [0, [1.2.3, '8.0']]")),
            vec![finding("E3691", "Properties.EngineVersion", VERSION_FINDING, 17, &[])],
            "a value selected from literals is judged as authored"
        );
    }

    #[test]
    fn a_value_instance_an_intrinsic_selects_from_a_parameter_is_judged_only_once_a_caller_fixes_it() {
        let store = store(vec![
            record("E3716", "AWS::EC2::VPNGateway", &["Properties", "Type"], json!({ "enum": ["ipsec.1"] })),
            record("W3702", LAMBDA_FUNCTION, &["Properties", "Layers", "*"], json!({ "pattern": NOT_AWS_LAYER })),
        ]);
        let template = "Parameters:\n  GatewayType:\n    Type: String\n    Default: bogus\n  Layer:\n    Type: String\n    \
                        Default: arn:aws:lambda:::awslayer:Param\nResources:\n  Gateway:\n    Type: AWS::EC2::VPNGateway\n    \
                        Properties:\n      Type: !Select [0, [!Ref GatewayType, ipsec.1]]\n  Fn:\n    Type: AWS::Lambda::Function\n    \
                        Properties:\n      Layers:\n        - !Select [0, [!Ref Layer, arn:aws:lambda:us-east-1:111122223333:layer:own:1]]\n        \
                        - arn:aws:lambda:::awslayer:Base\n";
        let literal_layer = finding(
            "W3702",
            "Properties.Layers.1",
            &format!("'arn:aws:lambda:::awslayer:Base' does not match '{NOT_AWS_LAYER}'"),
            18,
            &[],
        );

        assert_eq!(
            findings(&store, template),
            vec![literal_layer],
            "a selected Default is not the deployment value; the literal item beside it is judged"
        );
        assert_eq!(
            findings_with_parameters(
                &store,
                template,
                &[("GatewayType", "bogus"), ("Layer", "arn:aws:lambda:::awslayer:Param")]
            ),
            vec![
                finding("E3716", "Properties.Type", "'bogus' is not one of ['ipsec.1']", 12, &[]),
                finding(
                    "W3702",
                    "Properties.Layers.0",
                    &format!("'arn:aws:lambda:::awslayer:Param' does not match '{NOT_AWS_LAYER}'"),
                    17,
                    &[],
                ),
                finding(
                    "W3702",
                    "Properties.Layers.1",
                    &format!("'arn:aws:lambda:::awslayer:Base' does not match '{NOT_AWS_LAYER}'"),
                    18,
                    &[],
                ),
            ],
            "explicit overrides are the deployment values"
        );
    }

    #[test]
    fn a_nested_member_an_intrinsic_selects_from_a_parameter_is_not_judged_while_a_literal_beside_it_is() {
        let store = store(vec![record(
            "E3722",
            "AWS::CloudFront::Distribution",
            &["Properties", "DistributionConfig", "DefaultCacheBehavior"],
            forward_enum_schema(),
        )]);
        let template = |forwarded_values: &str| {
            format!(
                "Parameters:\n  Mode:\n    Type: String\n    Default: bogus\nResources:\n  Cdn:\n    \
                 Type: AWS::CloudFront::Distribution\n    Properties:\n      DistributionConfig:\n        Enabled: true\n        \
                 DefaultCacheBehavior:\n          TargetOriginId: origin\n          ViewerProtocolPolicy: allow-all\n          \
                 ForwardedValues:{forwarded_values}\n"
            )
        };
        let forward_path = "Properties.DistributionConfig.DefaultCacheBehavior.ForwardedValues.Cookies.Forward";

        assert_eq!(
            findings(
                &store,
                &template(
                    "\n            QueryString: !Select [0, [!Ref Mode, 'false']]\n            Cookies:\n              Forward: bogus"
                )
            ),
            vec![finding("E3722", forward_path, FORWARD_FINDING, 17, &[])],
            "a sibling selected from a parameter must not silence the literal leaf"
        );
        assert_eq!(
            findings(&store, &template(" !Select [0, [{ QueryString: false, Cookies: { Forward: bogus } }]]")),
            vec![finding("E3722", forward_path, FORWARD_FINDING, 14, &[])],
            "an object selected from literals is judged as authored"
        );
        let from_the_parameter = [
            (
                "the leaf",
                "\n            QueryString: false\n            Cookies:\n              Forward: !Select [0, [!Ref Mode, all]]",
            ),
            (
                "a member of the selected object",
                " !Select [0, [{ QueryString: false, Cookies: { Forward: !Ref Mode } }]]",
            ),
            (
                "the leaf through a pseudo parameter",
                "\n            QueryString: false\n            Cookies:\n              Forward: !Select [0, [!Ref AWS::Region, all]]",
            ),
        ];
        for (what, forwarded_values) in from_the_parameter {
            assert_eq!(
                findings(&store, &template(forwarded_values)),
                Vec::new(),
                "{what} selected from a parameter is decided at deployment"
            );
        }
    }

    #[test]
    fn a_value_without_an_authored_location_in_the_deployment_is_unknown_as_a_whole() {
        let template = "Parameters:\n  Env:\n    Type: String\n  LayerArn:\n    Type: String\n    \
                        Default: arn:aws:lambda:::awslayer:Default\nConditions:\n  C: !Equals [!Ref Env, prod]\n  \
                        Other: !Equals [!Ref Env, dev]\nResources:\n  Fn:\n    Type: AWS::Lambda::Function\n    \
                        Properties:\n      Layers:\n        \
                        - !If [C, !Select [0, [!Ref LayerArn, x]], arn:aws:lambda:::awslayer:Literal]\n        \
                        - !If [C, { Arn: !Ref LayerArn, Name: literal }, arn:aws:lambda:::awslayer:Literal]\n";
        let model = Arc::new(SemanticModel::parse(template.as_bytes(), ParseConfig::default()).expect("parses").model);
        let undecided = [HashMap::new(), HashMap::from([("Other".to_string(), true)])];
        for item_path in ["Properties.Layers.0", "Properties.Layers.1"] {
            let item = model.resolve_deep("Fn", item_path).expect("the item resolves");
            for conditions in &undecided {
                assert!(
                    matches!(
                        with_deployment_decided_values_unknown(&model, "Fn", item_path, &item, conditions),
                        ResolvedValue::Dynamic { .. }
                    ),
                    "{item_path} under {conditions:?} has a parameter below it and no authored location"
                );
            }
        }
    }

    #[test]
    fn a_resource_condition_scopes_a_finding_beside_a_deployment_decided_sibling() {
        let store = store(vec![record(
            "E3722",
            "AWS::CloudFront::Distribution",
            &["Properties", "DistributionConfig", "DefaultCacheBehavior"],
            forward_enum_schema(),
        )]);
        let template = "Parameters:\n  Env:\n    Type: String\n  QueryString:\n    Type: String\nConditions:\n  Prod: !Equals [!Ref Env, prod]\n\
                        Resources:\n  Cdn:\n    Type: AWS::CloudFront::Distribution\n    Condition: Prod\n    Properties:\n      \
                        DistributionConfig:\n        Enabled: true\n        DefaultCacheBehavior:\n          TargetOriginId: origin\n          \
                        ViewerProtocolPolicy: allow-all\n          ForwardedValues:\n            QueryString: !Ref QueryString\n            \
                        Cookies:\n              Forward: bogus\n";

        assert_eq!(
            findings(&store, template),
            vec![finding(
                "E3722",
                "Properties.DistributionConfig.DefaultCacheBehavior.ForwardedValues.Cookies.Forward",
                FORWARD_FINDING,
                21,
                &[("Prod", true)],
            )]
        );
    }

    #[test]
    fn a_dynamic_asserted_member_reports_nothing() {
        let template = db_instance_template("      Engine: mysql\n      EngineVersion: !Ref EngineParam\n");

        assert_eq!(findings(&db_instance_store(), &template), Vec::new());
    }

    #[test]
    fn a_valid_literal_configuration_reports_nothing() {
        let template = db_instance_template(
            "      Engine: mysql\n      EngineVersion: 8.0\n      KmsKeyId: some-key\n      StorageEncrypted: true\n",
        );

        assert_eq!(findings(&db_instance_store(), &template), Vec::new());
    }

    #[test]
    fn negated_alternatives_in_a_condition_hold_until_every_alternative_is_absent() {
        let replica = db_instance_template(
            "      Engine: mysql\n      EngineVersion: 8.0\n      KmsKeyId: some-key\n      \
             SourceDBInstanceIdentifier: primary\n",
        );
        let standalone =
            db_instance_template("      Engine: mysql\n      EngineVersion: 8.0\n      KmsKeyId: some-key\n");

        assert_eq!(findings(&db_instance_store(), &replica), Vec::new(), "a replica inherits encryption");
        assert_eq!(
            findings(&db_instance_store(), &standalone),
            vec![finding(
                "E3720",
                "Properties",
                "'StorageEncrypted' is a required property when 'Engine' matches '^(?!custom-).*$' and 'KmsKeyId' is \
                 specified and none of ['SourceDBInstanceIdentifier', 'SourceDbiResourceId'] is specified",
                11,
                &[],
            )]
        );
    }

    #[test]
    fn false_schemas_forbid_a_present_member_and_detect_an_absent_one() {
        let store = store(vec![record("E3719", DB_INSTANCE, PROPERTIES, cluster_member_backup_retention_schema())]);
        let cluster_member = db_instance_template(
            "      Engine: aurora-mysql\n      DBClusterIdentifier: cluster\n      BackupRetentionPeriod: 7\n",
        );
        let standalone_over = db_instance_template("      Engine: mysql\n      BackupRetentionPeriod: 40\n");
        let standalone_at_limit = db_instance_template("      Engine: mysql\n      BackupRetentionPeriod: 35\n");

        assert_eq!(
            findings(&store, &cluster_member),
            vec![finding(
                "E3719",
                "Properties.BackupRetentionPeriod",
                "'BackupRetentionPeriod' is not allowed when 'DBClusterIdentifier' is specified",
                14,
                &[],
            )]
        );
        assert_eq!(
            findings(&store, &standalone_over),
            vec![finding(
                "E3719",
                "Properties.BackupRetentionPeriod",
                "40 is greater than the maximum of 35 when 'DBClusterIdentifier' is not specified and 'Engine' \
                 matches '^(?!aurora).*$' and 'SourceDBInstanceIdentifier' is not specified",
                13,
                &[],
            )]
        );
        assert_eq!(findings(&store, &standalone_at_limit), Vec::new());
    }

    #[test]
    fn a_required_member_removed_by_a_condition_fires_only_in_that_scenario() {
        let store = store(vec![record(
            "E3661",
            HEALTH_CHECK,
            &["Properties", "HealthCheckConfig"],
            health_check_type_schema(),
        )]);
        let template = "Parameters:\n  Env:\n    Type: String\nConditions:\n  HasAlarm: !Equals [!Ref Env, prod]\nResources:\n  Check:\n    Type: AWS::Route53::HealthCheck\n    \
                        Properties:\n      HealthCheckConfig:\n        Type: CLOUDWATCH_METRIC\n        \
                        AlarmIdentifier: !If [HasAlarm, { Name: alarm, Region: us-east-1 }, !Ref AWS::NoValue]\n";

        assert_eq!(
            findings(&store, template),
            vec![finding(
                "E3661",
                "Properties.HealthCheckConfig",
                "'AlarmIdentifier' is a required property when 'Type' is 'CLOUDWATCH_METRIC'",
                10,
                &[("HasAlarm", false)],
            )]
        );
    }

    #[test]
    fn an_absent_condition_member_holds_when_the_condition_does_not_require_it() {
        let store = store(vec![record(
            "E3661",
            HEALTH_CHECK,
            &["Properties", "HealthCheckConfig"],
            health_check_type_schema(),
        )]);
        let template = "Resources:\n  Check:\n    Type: AWS::Route53::HealthCheck\n    Properties:\n      HealthCheckConfig:\n        \
                        FullyQualifiedDomainName: example.com\n";

        assert_eq!(
            findings(&store, template),
            vec![finding(
                "E3661",
                "Properties.HealthCheckConfig",
                "'AlarmIdentifier' is a required property when 'Type' is 'CLOUDWATCH_METRIC'",
                5,
                &[],
            )]
        );
    }

    #[test]
    fn a_nested_target_that_is_absent_or_dynamic_is_not_evaluated() {
        let store = store(vec![record(
            "E3661",
            HEALTH_CHECK,
            &["Properties", "HealthCheckConfig"],
            health_check_type_schema(),
        )]);
        let absent =
            "Resources:\n  Check:\n    Type: AWS::Route53::HealthCheck\n    Properties:\n      HealthCheckTags: []\n";
        let dynamic = "Parameters:\n  Config:\n    Type: String\nResources:\n  Check:\n    Type: AWS::Route53::HealthCheck\n    \
                       Properties:\n      HealthCheckConfig: !Ref Config\n";

        assert_eq!(findings(&store, absent), Vec::new());
        assert_eq!(findings(&store, dynamic), Vec::new());
    }

    #[test]
    fn type_conditions_use_cloudformation_coercion_and_stay_unknown_for_references() {
        let store = store(vec![record("E3683", TARGET_GROUP, PROPERTIES, geneve_port_schema())]);
        let template = |port: &str| {
            format!(
                "Parameters:\n  PortParam:\n    Type: Number\nResources:\n  Group:\n    Type: AWS::ElasticLoadBalancingV2::TargetGroup\n    \
                 Properties:\n      Protocol: GENEVE\n      Port: {port}\n"
            )
        };

        assert_eq!(
            findings(&store, &template("80")),
            vec![finding(
                "E3683",
                "Properties.Port",
                "'80' is not one of [6081, '6081'] when 'Protocol' is specified and 'Protocol' is one of ['GENEVE']",
                9,
                &[],
            )]
        );
        assert_eq!(findings(&store, &template("6081")), Vec::new(), "the integer form is accepted");
        assert_eq!(findings(&store, &template("'6081'")), Vec::new(), "the string form is accepted");
        assert_eq!(findings(&store, &template("!Ref PortParam")), Vec::new(), "a reference is unknown");
    }

    #[test]
    fn strings_match_enum_and_const_exactly() {
        let replica_mode_schema = json!({
            "if": { "properties": { "Engine": { "const": "oracle-ee" } }, "required": ["Engine", "ReplicaMode"] },
            "then": { "properties": { "ReplicaMode": { "enum": ["mounted", "open-read-only"] } } }
        });
        let store = store(vec![
            record("E3721", DB_INSTANCE, PROPERTIES, replica_mode_schema),
            record("E3720", DB_INSTANCE, PROPERTIES, kms_storage_encrypted_schema()),
        ]);
        let template = |replica_mode: &str, storage_encrypted: &str| {
            db_instance_template(&format!(
                "      Engine: oracle-ee\n      ReplicaMode: {replica_mode}\n      KmsKeyId: some-key\n      \
                 StorageEncrypted: {storage_encrypted}\n"
            ))
        };

        assert_eq!(
            findings(&store, &template("Mounted", "true")),
            vec![finding(
                "E3721",
                "Properties.ReplicaMode",
                "'Mounted' is not one of ['mounted', 'open-read-only'] when 'Engine' is 'oracle-ee' and 'ReplicaMode' \
                 is specified",
                13,
                &[],
            )],
            "a value differing only in letter case does not match"
        );
        assert_eq!(findings(&store, &template("mounted", "true")), Vec::new(), "the exact spelling matches");
        assert_eq!(findings(&store, &template("mounted", "'true'")), Vec::new(), "a boolean matches its string form");
        assert_eq!(
            findings(&store, &template("mounted", "'True'")),
            Vec::new(),
            "a case variant the fragment lists itself matches"
        );
        assert_eq!(
            findings(&store, &template("mounted", "'TRUE'")),
            vec![finding(
                "E3720",
                "Properties.StorageEncrypted",
                "'TRUE' is not one of ['true', 'True', true] when 'Engine' matches '^(?!custom-).*$' and 'KmsKeyId' is \
                 specified and none of ['SourceDBInstanceIdentifier', 'SourceDbiResourceId'] is specified",
                15,
                &[],
            )],
            "a case variant the fragment does not list is rejected"
        );
    }

    /// Containers whose members a parameter decides, so neither is concrete.
    const KNOWN_CONTAINERS: [(&str, &str); 2] = [("an object", "{ Name: !Ref Param }"), ("a list", "[!Ref Param]")];

    #[test]
    fn a_known_container_fails_scalar_alternatives_and_holds_outside_scalar_scope() {
        let template = |value: &str| {
            format!(
                "Parameters:\n  Param:\n    Type: String\nResources:\n  Gateway:\n    Type: AWS::EC2::VPNGateway\n    \
                 Properties:\n      Type: {value}\n"
            )
        };
        let constraints = [
            (json!({ "enum": ["ipsec.1"] }), Some("is not one of ['ipsec.1']")),
            (json!({ "const": "ipsec.1" }), Some("does not equal 'ipsec.1'")),
            (json!({ "pattern": "^ipsec" }), None),
            (json!({ "maxLength": 1 }), None),
            (json!({ "minLength": 1 }), None),
            (json!({ "minimum": 1 }), None),
        ];

        for (constraint, failure) in constraints {
            let store =
                store(vec![record("E3716", "AWS::EC2::VPNGateway", &["Properties", "Type"], constraint.clone())]);
            for (container, authored) in KNOWN_CONTAINERS {
                let expected: Vec<Finding> = failure
                    .map(|tail| finding("E3716", "Properties.Type", &format!("{container} {tail}"), 8, &[]))
                    .into_iter()
                    .collect();
                assert_eq!(findings(&store, &template(authored)), expected, "{constraint} on {container}");
            }
            assert_eq!(findings(&store, &template("!Ref Param")), Vec::new(), "{constraint} on a reference is unknown");
        }
    }

    #[test]
    fn a_known_container_decides_scalar_conditions_directly_and_under_not() {
        let template = |config: &str| {
            format!(
                "Parameters:\n  Param:\n    Type: String\nResources:\n  Db:\n    Type: AWS::RDS::DBInstance\n    \
                 Properties:\n      Config: {config}\n"
            )
        };
        let branch_taken = |found: Vec<Finding>| -> Option<&'static str> {
            assert!(found.len() <= 1, "{found:?}");
            found.first().map(|finding| if finding.message.starts_with("'ThenMarker'") { "then" } else { "else" })
        };
        let conditions = [
            (json!({ "enum": ["a"] }), "else"),
            (json!({ "const": "a" }), "else"),
            (json!({ "pattern": "^a$" }), "then"),
            (json!({ "maxLength": 1 }), "then"),
            (json!({ "minLength": 1 }), "then"),
            (json!({ "minimum": 1 }), "then"),
            (json!({ "not": { "enum": ["a"] } }), "then"),
            (json!({ "not": { "const": "a" } }), "then"),
            (json!({ "not": { "pattern": "^a$" } }), "else"),
            (json!({ "not": { "maxLength": 1 } }), "else"),
            (json!({ "not": { "minLength": 1 } }), "else"),
            (json!({ "not": { "minimum": 1 } }), "else"),
        ];

        for (condition, expected_branch) in conditions {
            let store = store(vec![record(
                "E3691",
                DB_INSTANCE,
                PROPERTIES,
                json!({
                    "if": { "properties": { "Config": condition }, "required": ["Config"] },
                    "then": { "required": ["ThenMarker"] },
                    "else": { "required": ["ElseMarker"] }
                }),
            )]);
            for (container, authored) in KNOWN_CONTAINERS {
                assert_eq!(
                    branch_taken(findings(&store, &template(authored))),
                    Some(expected_branch),
                    "{condition} on {container}"
                );
            }
            assert_eq!(
                branch_taken(findings(&store, &template("!Ref Param"))),
                None,
                "{condition} on a reference is unknown"
            );
        }
    }

    #[test]
    fn a_mixed_case_value_does_not_satisfy_an_enum_condition() {
        let store = store(vec![record("E3683", TARGET_GROUP, PROPERTIES, geneve_port_schema())]);
        let template = |protocol: &str| {
            format!(
                "Resources:\n  Group:\n    Type: AWS::ElasticLoadBalancingV2::TargetGroup\n    Properties:\n      \
                 Protocol: {protocol}\n      Port: 80\n"
            )
        };

        assert_eq!(findings(&store, &template("geneve")), Vec::new(), "the condition is not met, so its branch is not");
        assert_eq!(findings(&store, &template("GENEVE")).len(), 1);
    }

    #[test]
    fn a_declared_case_insensitive_member_matches_in_any_case_only_at_its_own_type() {
        let cluster_store = store(vec![record("E3690", "AWS::RDS::DBCluster", PROPERTIES, engine_version_schema())]);
        let instance = |engine: &str, version: &str| {
            db_instance_template(&format!("      Engine: {engine}\n      EngineVersion: {version}\n"))
        };
        let cluster = "Resources:\n  Cluster:\n    Type: AWS::RDS::DBCluster\n    Properties:\n      Engine: MySQL\n      \
                       EngineVersion: 8.0\n";

        assert_eq!(
            findings(&db_instance_store(), &instance("MySQL", "8.0")),
            Vec::new(),
            "the engine name is accepted"
        );
        assert_eq!(
            findings(&db_instance_store(), &instance("MySQL", "1.2.3")),
            vec![finding(
                "E3691",
                "Properties.EngineVersion",
                "'1.2.3' is not one of ['5.7', '8.0'] when 'Engine' is 'mysql' and 'EngineVersion' is specified",
                13,
                &[],
            )],
            "the engine condition selects its branch regardless of case"
        );
        assert_eq!(
            findings(&cluster_store, cluster),
            vec![finding(
                "E3690",
                "Properties.Engine",
                "'MySQL' is not one of ['mysql', 'postgres'] when 'Engine' is specified",
                5,
                &[]
            )],
            "the declaration names the DB instance only"
        );
    }

    #[test]
    fn wildcard_list_items_report_at_their_authored_index_with_their_branch() {
        let store = store(vec![record(
            "E3716",
            LAMBDA_FUNCTION,
            &["Properties", "Layers", "*"],
            json!({ "pattern": NOT_AWS_LAYER }),
        )]);
        let template = "Parameters:\n  Env:\n    Type: String\nConditions:\n  UseExtra: !Equals [!Ref Env, prod]\nResources:\n  Fn:\n    Type: AWS::Lambda::Function\n    Properties:\n      \
                        Layers:\n        - !If [UseExtra, 'arn:aws:lambda:::awslayer:Extra', !Ref AWS::NoValue]\n        \
                        - arn:aws:lambda:us-east-1:123456789012:layer:mine:1\n        - arn:aws:lambda:::awslayer:Base\n";

        assert_eq!(
            findings(&store, template),
            vec![
                finding(
                    "E3716",
                    "Properties.Layers.0",
                    &format!("'arn:aws:lambda:::awslayer:Extra' does not match '{NOT_AWS_LAYER}'"),
                    11,
                    &[("UseExtra", true)],
                ),
                finding(
                    "E3716",
                    "Properties.Layers.2",
                    &format!("'arn:aws:lambda:::awslayer:Base' does not match '{NOT_AWS_LAYER}'"),
                    13,
                    &[],
                ),
            ]
        );
    }

    #[test]
    fn a_whole_list_chosen_by_a_condition_is_evaluated_per_branch() {
        let store = store(vec![record(
            "E3716",
            LAMBDA_FUNCTION,
            &["Properties", "Layers", "*"],
            json!({ "pattern": NOT_AWS_LAYER }),
        )]);
        let template = "Parameters:\n  Env:\n    Type: String\nConditions:\n  Prod: !Equals [!Ref Env, prod]\nResources:\n  Fn:\n    Type: AWS::Lambda::Function\n    Properties:\n      \
                        Layers: !If\n        - Prod\n        - ['arn:aws:lambda:::awslayer:Prod']\n        - ['arn:aws:lambda:::awslayer:Dev']\n";

        let found = findings(&store, template);

        assert_eq!(found.len(), 2, "{found:?}");
        assert_eq!(found[0].conditions, vec![("Prod".to_string(), false)]);
        assert_eq!(found[0].line, 13, "the Dev branch item is anchored on its own line");
        assert_eq!(found[1].conditions, vec![("Prod".to_string(), true)]);
        assert_eq!(found[1].line, 12);
    }

    #[test]
    fn nested_wildcards_descend_lists_within_lists() {
        let store = store(vec![record(
            "E3671",
            SPOT_FLEET,
            &[
                "Properties",
                "SpotFleetRequestConfigData",
                "LaunchSpecifications",
                "*",
                "BlockDeviceMappings",
                "*",
                "Ebs",
            ],
            json!({ "if": { "properties": { "VolumeType": { "const": "io1" } }, "required": ["VolumeType"] }, "then": { "required": ["Iops"] } }),
        )]);
        let template = "Resources:\n  Fleet:\n    Type: AWS::EC2::SpotFleet\n    Properties:\n      SpotFleetRequestConfigData:\n        \
                        LaunchSpecifications:\n          - BlockDeviceMappings:\n              - DeviceName: /dev/sda\n                \
                        Ebs: { VolumeType: gp3 }\n              - DeviceName: /dev/sdb\n                Ebs: { VolumeType: io1 }\n";

        assert_eq!(
            findings(&store, template),
            vec![finding(
                "E3671",
                "Properties.SpotFleetRequestConfigData.LaunchSpecifications.0.BlockDeviceMappings.1.Ebs",
                "'Iops' is a required property when 'VolumeType' is 'io1'",
                11,
                &[],
            )]
        );
    }

    #[test]
    fn a_wildcard_over_a_map_reaches_every_member() {
        let store = store(vec![record(
            "E3716",
            LAMBDA_FUNCTION,
            &["Properties", "Environment", "Variables", "*"],
            json!({ "pattern": "^[A-Z_]+$" }),
        )]);
        let template = "Resources:\n  Fn:\n    Type: AWS::Lambda::Function\n    Properties:\n      Environment:\n        Variables:\n          \
                        GOOD: ALPHA\n          BAD: lower\n";

        assert_eq!(
            findings(&store, template),
            vec![finding(
                "E3716",
                "Properties.Environment.Variables.BAD",
                "'lower' does not match '^[A-Z_]+$'",
                8,
                &[]
            )]
        );
    }

    #[test]
    fn applications_apply_only_at_the_reviewed_type_and_target() {
        let store = db_instance_store();
        let template = "Resources:\n  Cluster:\n    Type: AWS::RDS::DBCluster\n    Properties:\n      Engine: mysql\n      \
                        EngineVersion: 1.2.3\n  Db:\n    Type: AWS::RDS::DBInstance\n    Properties:\n      Engine: mysql\n      \
                        EngineVersion: 1.2.3\n      Endpoint:\n        Engine: mysql\n        EngineVersion: 1.2.3\n";

        let found = findings(&store, template);

        assert_eq!(found.len(), 1, "neither the cluster nor the nested object is a reviewed target: {found:?}");
        assert_eq!(found[0].path, "Properties.EngineVersion");
    }

    #[test]
    fn exclusivity_and_invalid_branches_report_at_the_members_and_the_instance() {
        let store = store(vec![
            record(
                "E3691",
                DB_INSTANCE,
                PROPERTIES,
                json!({ "if": { "required": ["A"] }, "then": { "not": { "anyOf": [{ "required": ["B"] }, { "required": ["C", "D"] }] } } }),
            ),
            record("E3720", DB_INSTANCE, PROPERTIES, json!({ "if": { "required": ["E"] }, "then": false })),
        ]);
        let template = db_instance_template("      A: 1\n      B: 2\n      C: 3\n      D: 4\n      E: 5\n");

        assert_eq!(
            findings(&store, &template),
            vec![
                finding("E3691", "Properties.B", "'B' is not allowed when 'A' is specified", 13, &[]),
                finding("E3691", "Properties.C", "'C' and 'D' are not allowed together when 'A' is specified", 14, &[]),
                finding(
                    "E3720",
                    "Properties",
                    "RDS DB instances with KmsKeyId must set StorageEncrypted to true for non-custom engines: 'E' is \
                     specified",
                    11,
                    &[],
                ),
            ]
        );
    }

    /// The shape of the deprecated-engine-version fragments: a whole
    /// configuration is forbidden once the version is one of many enumerated.
    fn deprecated_version_schema() -> Value {
        json!({
            "allOf": [
                {
                    "if": {
                        "properties": {
                            "Engine": { "const": "mysql" },
                            "EngineVersion": { "enum": ["5.7.44", "8.0.39"], "type": ["string", "number"] }
                        },
                        "required": ["Engine", "EngineVersion"]
                    },
                    "then": false
                },
                {
                    "if": {
                        "properties": {
                            "Engine": { "const": "postgres" },
                            "EngineVersion": { "enum": ["11.22", "16.4"], "type": ["string", "number"] }
                        },
                        "required": ["Engine", "EngineVersion"]
                    },
                    "then": false
                }
            ]
        })
    }

    #[test]
    fn a_forbidden_configuration_is_reported_by_its_authored_values_not_the_enumeration() {
        let store = store(vec![record("W3691", DB_INSTANCE, PROPERTIES, deprecated_version_schema())]);
        let lead_in = "RDS DB instance EngineVersion is deprecated and cannot be used to create new DB instances";
        let template = "Parameters:\n  Env:\n    Type: String\n  Version:\n    Type: String\nConditions:\n  Prod: !Equals [!Ref Env, prod]\n\
                        Resources:\n  Deprecated:\n    Type: AWS::RDS::DBInstance\n    Properties:\n      Engine: postgres\n      \
                        EngineVersion: '11.22'\n  MixedCase:\n    Type: AWS::RDS::DBInstance\n    Properties:\n      Engine: MySQL\n      \
                        EngineVersion: 5.7.44\n  Branches:\n    Type: AWS::RDS::DBInstance\n    Properties:\n      Engine: postgres\n      \
                        EngineVersion: !If [Prod, '16.4', '15.8']\n  Unknown:\n    Type: AWS::RDS::DBInstance\n    Properties:\n      \
                        Engine: postgres\n      EngineVersion: !Ref Version\n";

        assert_eq!(
            findings(&store, template),
            vec![
                finding(
                    "W3691",
                    "Properties",
                    &format!("{lead_in}: 'Engine' is 'MySQL' and 'EngineVersion' is '5.7.44'"),
                    16,
                    &[],
                ),
                finding(
                    "W3691",
                    "Properties",
                    &format!("{lead_in}: 'Engine' is 'postgres' and 'EngineVersion' is '11.22'"),
                    11,
                    &[],
                ),
                finding(
                    "W3691",
                    "Properties",
                    &format!("{lead_in}: 'Engine' is 'postgres' and 'EngineVersion' is '16.4'"),
                    21,
                    &[("Prod", true)],
                ),
            ],
            "the authored spelling and the selected branch value are named; the enumeration is not"
        );
    }

    /// The synced fragment of `resource_type` whose first `allOf` block forbids
    /// a whole configuration: the deprecated engine version fragments.
    fn synced_forbidding_fragment(resource_type: &str) -> Value {
        let extensions: Value =
            serde_json::from_str(include_str!("../../data-source/generated/schema-validator/extensions.json"))
                .expect("the synced extensions parse");
        extensions[resource_type]
            .as_array()
            .expect("fragments")
            .iter()
            .find(|fragment| fragment["allOf"][0]["then"] == json!(false))
            .cloned()
            .expect("a forbidding fragment is synced")
    }

    #[test]
    fn deprecated_engine_versions_are_reported_by_engine_and_version_in_every_scenario() {
        let store = store(vec![
            record("W3691", DB_INSTANCE, PROPERTIES, synced_forbidding_fragment("Aws::Rds::Dbinstance")),
            record("W3690", "AWS::RDS::DBCluster", PROPERTIES, synced_forbidding_fragment("Aws::Rds::Dbcluster")),
        ]);
        let instance_lead_in =
            "RDS DB instance EngineVersion is deprecated and cannot be used to create new DB instances";
        let cluster_lead_in = "RDS DB cluster EngineVersion is deprecated and cannot be used to create new DB clusters";

        assert_eq!(
            findings(
                &store,
                include_str!("../../resources/templates/bad/W3691_rds_instance_engine_version_deprecated.yaml")
            ),
            vec![
                finding(
                    "W3691",
                    "Properties",
                    &format!("{instance_lead_in}: 'Engine' is 'MySQL' and 'EngineVersion' is '5.7.44'"),
                    29,
                    &[]
                ),
                finding(
                    "W3691",
                    "Properties",
                    &format!("{instance_lead_in}: 'Engine' is 'mysql' and 'EngineVersion' is '5.7.44'"),
                    16,
                    &[]
                ),
                finding(
                    "W3691",
                    "Properties",
                    &format!("{instance_lead_in}: 'Engine' is 'postgres' and 'EngineVersion' is '11.22'"),
                    42,
                    &[("IsProd", false)]
                ),
                finding(
                    "W3691",
                    "Properties",
                    &format!("{instance_lead_in}: 'Engine' is 'postgres' and 'EngineVersion' is '11.22'"),
                    56,
                    &[("IsProd", true)]
                ),
                finding(
                    "W3691",
                    "Properties",
                    &format!("{instance_lead_in}: 'Engine' is 'postgres' and 'EngineVersion' is '11.22'"),
                    69,
                    &[]
                ),
                finding(
                    "W3691",
                    "Properties",
                    &format!("{instance_lead_in}: 'Engine' is 'postgres' and 'EngineVersion' is '17.6'"),
                    42,
                    &[("IsProd", true)]
                ),
            ]
        );
        assert_eq!(
            findings(
                &store,
                include_str!("../../resources/templates/bad/W3690_rds_cluster_engine_version_deprecated.yaml")
            ),
            vec![
                finding(
                    "W3690",
                    "Properties",
                    &format!(
                        "{cluster_lead_in}: 'Engine' is 'aurora-mysql' and 'EngineVersion' is '5.7.mysql_aurora.2.04.0'"
                    ),
                    16,
                    &[]
                ),
                finding(
                    "W3690",
                    "Properties",
                    &format!("{cluster_lead_in}: 'Engine' is 'aurora-postgresql' and 'EngineVersion' is '16.4'"),
                    27,
                    &[("IsProd", false)]
                ),
                finding(
                    "W3690",
                    "Properties",
                    &format!("{cluster_lead_in}: 'Engine' is 'aurora-postgresql' and 'EngineVersion' is '16.4'"),
                    39,
                    &[("IsProd", true)]
                ),
            ]
        );
        let supported_instance_versions = "Resources:\n  MixedCaseMySql:\n    Type: AWS::RDS::DBInstance\n    Properties:\n      Engine: MySQL\n      EngineVersion: '8.0'\n  PostgreSql:\n    Type: AWS::RDS::DBInstance\n    Properties:\n      Engine: postgres\n      EngineVersion: '17.12'\n";
        let supported_cluster_versions = "Resources:\n  AuroraMySql:\n    Type: AWS::RDS::DBCluster\n    Properties:\n      Engine: aurora-mysql\n      EngineVersion: '8.0.mysql_aurora.3.08.2'\n  AuroraPostgreSql:\n    Type: AWS::RDS::DBCluster\n    Properties:\n      Engine: aurora-postgresql\n      EngineVersion: '17.12'\n";
        assert_eq!(findings(&store, supported_instance_versions), Vec::new());
        assert_eq!(findings(&store, supported_cluster_versions), Vec::new());

        let never_created = "Parameters:\n  Env:\n    Type: String\nConditions:\n  IsProd: !Equals [!Ref Env, prod]\n  \
                             Never: !And [!Condition IsProd, !Not [!Condition IsProd]]\nResources:\n  Created:\n    \
                             Type: AWS::RDS::DBInstance\n    Properties:\n      Engine: postgres\n      \
                             EngineVersion: '11.22'\n  NeverCreated:\n    Type: AWS::RDS::DBInstance\n    \
                             Condition: Never\n    Properties:\n      Engine: postgres\n      EngineVersion: '11.22'\n";
        assert_eq!(
            findings(&store, never_created),
            vec![finding(
                "W3691",
                "Properties",
                &format!("{instance_lead_in}: 'Engine' is 'postgres' and 'EngineVersion' is '11.22'"),
                10,
                &[]
            )],
            "the same pair on an instance that no deployment creates is not reported"
        );
    }

    #[test]
    fn a_resource_whose_properties_are_an_intrinsic_is_not_judged() {
        let template = "Parameters:\n  Config:\n    Type: String\nResources:\n  Db:\n    Type: AWS::RDS::DBInstance\n    \
                        Properties:\n      Fn::Transform:\n        Name: AWS::Include\n        Parameters:\n          Location: s3://b/k\n";

        assert_eq!(findings(&db_instance_store(), template), Vec::new());
    }

    #[test]
    fn condition_text_names_each_predicate() {
        let condition = compile_fragment(&json!({
            "if": {
                "properties": {
                    "Type": { "enum": ["TOKEN", "REQUEST"], "type": "string" },
                    "Ttl": { "minimum": 1, "maximum": 3600 },
                    "Name": { "pattern": "^a", "minLength": 2 },
                    "Gone": false
                },
                "required": ["Type", "Other"],
                "anyOf": [{ "required": ["X"] }, { "required": ["Y"], "properties": { "Z": { "const": 1 } } }],
                "not": { "required": ["W"] }
            },
            "then": false
        }))
        .expect("compiles");
        let Assertion::Conditional { condition, .. } = &condition.assertions[0] else {
            panic!("a conditional");
        };

        assert_eq!(
            render_condition(condition).as_deref(),
            Some(
                "'Gone' is not specified and 'Name' matches '^a' and 'Name' has at least 2 characters and 'Ttl' is at \
                 least 1 and 'Ttl' is at most 3600 and 'Type' is one of ['TOKEN', 'REQUEST'] and 'Other' is specified \
                 and ('X' is specified or 'Y' is specified and 'Z' is 1) and 'W' is not specified"
            )
        );
        assert_eq!(render_condition(&Condition { predicates: vec![Predicate::Type(vec![TypeName::Object])] }), None);
    }

    #[test]
    fn load_refuses_documents_it_cannot_report_faithfully() {
        let rejected = [
            (
                vec![record("E9999", DB_INSTANCE, PROPERTIES, json!({ "required": ["A"] }))],
                "aws_test/e9999.json (owner E9999) names a rule the registry does not define",
            ),
            (
                vec![record("E3691", DB_INSTANCE, &["Metadata"], json!({ "required": ["A"] }))],
                "names a target that does not parse: first segment after resource type must be 'Properties'",
            ),
            (
                vec![
                    record("E3691", DB_INSTANCE, PROPERTIES, json!({ "required": ["A"] })),
                    record("E3691", DB_INSTANCE, PROPERTIES, json!({ "required": ["B"] })),
                ],
                "is applied at Resources/AWS::RDS::DBInstance/Properties more than once",
            ),
            (
                vec![record(
                    "E3691",
                    DB_INSTANCE,
                    PROPERTIES,
                    json!({ "if": { "required": ["A"] }, "then": { "properties": { "Tags": { "items": {} } } } }),
                )],
                "uses \"items\" at /then/properties/Tags/items, which the targeted evaluator does not evaluate",
            ),
            (
                vec![record("E3691", DB_INSTANCE, PROPERTIES, json!({ "properties": { "Name": { "pattern": "(" } } }))],
                "states the pattern '(', which does not compile",
            ),
        ];

        for (records, expected) in rejected {
            let error = load(records).expect_err("the store must refuse the document");
            assert!(error.contains(expected), "expected '{expected}' in: {error}");
        }
        let malformed = TargetedExtensionStore::load(br#"{"applications": []}"#).expect_err("wrong shape");
        assert!(
            malformed.starts_with("the embedded extension applications are not the expected document"),
            "{malformed}"
        );
    }

    fn embedded_store() -> TargetedExtensionStore {
        TargetedExtensionStore::load(&EXTENSION_APPLICATIONS_BYTES)
            .expect("the full embedded document compiles, parses, and is unique")
    }

    #[test]
    fn fsx_storage_capacity_range_reports_only_the_invalid_literal() {
        let template = "Resources:\n  TooSmallWindows:\n    Type: AWS::FSx::FileSystem\n    Properties:\n      FileSystemType: WINDOWS\n      StorageCapacity: 31\n  MinimumWindows:\n    Type: AWS::FSx::FileSystem\n    Properties:\n      FileSystemType: WINDOWS\n      StorageCapacity: 32\n";

        assert_eq!(
            findings(&embedded_store(), template),
            vec![finding(
                "E3725",
                "Properties.StorageCapacity",
                "31 is less than the minimum of 32 when 'FileSystemType' is one of ['WINDOWS']",
                6,
                &[],
            )]
        );
    }

    #[test]
    fn vpn_gateway_type_reports_only_the_unsupported_literal() {
        let template = "Resources:\n  Unsupported:\n    Type: AWS::EC2::VPNGateway\n    Properties:\n      Type: bogus\n  Supported:\n    Type: AWS::EC2::VPNGateway\n    Properties:\n      Type: ipsec.1\n";

        assert_eq!(
            findings(&embedded_store(), template),
            vec![finding("W3703", "Properties.Type", "'bogus' is not one of ['ipsec.1']", 5, &[])]
        );
    }

    #[test]
    fn embedded_applications_load_once_every_owner_is_registered() {
        let document: ExtensionApplicationsDocument =
            serde_json::from_slice(&EXTENSION_APPLICATIONS_BYTES).expect("the embedded document deserializes");
        let unregistered: BTreeSet<&str> = document
            .extension_applications
            .iter()
            .filter(|application| lookup_rule(&application.owner).is_none())
            .map(|application| application.owner.as_str())
            .collect();
        assert!(unregistered.is_empty(), "every embedded owner must be registered: {unregistered:?}");

        let store = TargetedExtensionStore::load(&EXTENSION_APPLICATIONS_BYTES)
            .expect("the full embedded document compiles, parses, and is unique");

        let db_instance: Vec<(&str, Vec<&str>)> = store
            .applications_for(DB_INSTANCE)
            .iter()
            .map(|application| (application.owner(), application.target().iter().map(segment_name).collect()))
            .collect();
        assert!(db_instance.contains(&("E3691", vec!["Properties"])), "{db_instance:?}");
        assert!(db_instance.contains(&("E3720", vec!["Properties"])), "{db_instance:?}");
        let health_check = store.applications_for(HEALTH_CHECK);
        assert_eq!(health_check.len(), 1);
        assert_eq!(health_check[0].owner(), "E3661");
        assert_eq!(
            health_check[0].target().iter().map(segment_name).collect::<Vec<_>>(),
            ["Properties", "HealthCheckConfig"]
        );
        assert!(
            store.applications_for("AWS::EC2::Instance").is_empty(),
            "a fragment synced under one type applies only where reviewed"
        );
    }
}

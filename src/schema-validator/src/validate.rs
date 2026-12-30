use crate::compiled::{CompiledSchema, ConditionSchema, DiagnosticRule, IfThenElse, PropSchema, PropType, SubSchema};
use crate::store::CompiledSchemaStore;
use data_source::schema_compiler::{RefSiblings as BuildRefSiblings, compile_prop_schema};
use diagnostics::{Diagnostic, Phase, RegisteredDiagnostic, ViolationContext, resolve_section_span};
use rules::{RuleOrigin, format_rule_for_format, lookup_rule};
use std::borrow::Cow;
use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, LazyLock};
use template_model::coercion::{CoerceResult, coerce_to_number, coerce_to_string, coerce_value, scalar_eq};
use template_model::conditions::Satisfiability;
use template_model::consts::{
    FN_CONDITION, FN_FOR_EACH_KEY_PREFIX, FN_IF, FN_REF, FN_TRANSFORM, INTRINSIC_FN_PATH_SEGMENTS, KEY_PROPERTIES,
    KEY_TYPE, MARKER_DYNAMIC, MAX_REQUIRED_PROPERTY_COMBINATIONS, MAX_SCHEMA_MATCH_DEPTH as MAX_MATCH_DEPTH,
    MAX_SCHEMA_SCENARIO_ASSIGNMENTS as MAX_GROUP_SCENARIO_ASSIGNMENTS,
    MAX_SCHEMA_SCENARIO_MERGE_ATTEMPTS as MAX_GROUP_SCENARIO_MERGE_ATTEMPTS, PARAM_TYPE_COMMA_DELIMITED_LIST,
    PARAM_TYPE_NUMBER, PARAM_TYPE_STRING, PSEUDO_NO_VALUE, SAM_FUNCTION_TYPE, SAM_SERVERLESS_TYPE_PREFIX,
};
use template_model::member_presence::{ContainerMember, MemberPresence, classify_members, extend_assignment};
use template_model::message::{render_value, render_value_list};
use template_model::model::{ResolvedResource, ScenarioStringIdentity};
use template_model::region_enums;
use template_model::resolved_value::{
    contains_dynamic_resolved, effective_path_from_scenario_source_path, is_json_marker_object, is_resolved_null,
    json_contains_markers, resolved_value_at_path,
};
use template_model::resolver::{RefKind, ResolvedValue};
use template_model::{
    BudgetKind, CompiledPattern, IAM_ROLE_ARN_PATTERN, IAM_ROLE_NAME_PATTERN, PSEUDO_PARAMETERS,
    SECURITY_GROUP_NAME_PATTERN, SemanticModel, compile_pattern, is_custom_resource_type, resolved_value_to_json,
};

/// Properties that accept a string value when used with `aws cloudformation package`.
/// Type checks are skipped for these paths when the value is a string.
const PACKAGING_PROPERTY_PATHS: &[(&str, &str)] = &[
    ("AWS::Lambda::Function", "Properties.Code"),
    ("AWS::Lambda::LayerVersion", "Properties.Content"),
    ("AWS::ApiGateway::RestApi", "Properties.BodyS3Location"),
    ("AWS::ElasticBeanstalk::ApplicationVersion", "Properties.SourceBundle"),
    ("AWS::StepFunctions::StateMachine", "Properties.DefinitionS3Location"),
    ("AWS::AppSync::GraphQLSchema", "Properties.DefinitionS3Location"),
    ("AWS::AppSync::Resolver", "Properties.RequestMappingTemplateS3Location"),
    ("AWS::AppSync::Resolver", "Properties.ResponseMappingTemplateS3Location"),
    ("AWS::AppSync::FunctionConfiguration", "Properties.RequestMappingTemplateS3Location"),
    ("AWS::AppSync::FunctionConfiguration", "Properties.ResponseMappingTemplateS3Location"),
    ("AWS::CloudFormation::Stack", "Properties.TemplateURL"),
    ("AWS::CodeCommit::Repository", "Properties.Code.S3"),
];

const LAMBDA_FUNCTION_TYPE: &str = "AWS::Lambda::Function";
const LAMBDA_TIMEOUT_PROPERTY: &str = "Timeout";
const RDS_DB_CLUSTER_TYPE: &str = "AWS::RDS::DBCluster";
const RDS_MULTI_AZ_RULE_ID: &str = "E3692";
const RDS_CLUSTER_RESTORE_PROPERTIES: &[&str] =
    &["SnapshotIdentifier", "SourceDBClusterIdentifier", "SourceDbClusterResourceId"];
const RDS_RESTORE_INHERITED_REQUIRED_PROPERTIES: &[&str] = &["AllocatedStorage", "DBClusterInstanceClass"];
const RDS_RESTORE_INHERITED_STORAGE_REQUIRED_PROPERTIES: &[&str] =
    &["AllocatedStorage", "DBClusterInstanceClass", "Iops"];

const LAMBDA_CAPACITY_PROVIDER_PROPERTY: &str = "CapacityProviderConfig";
const LAMBDA_TIMEOUT_WITHOUT_CAPACITY_PROVIDER_MAXIMUM: f64 = 1800.0;
const LAMBDA_TIMEOUT_WITHOUT_CAPACITY_PROVIDER_CONTEXT: &str = "for a function without CapacityProviderConfig";

/// Returns true if the value is an unresolved or malformed intrinsic function:
/// a JSON object with a single *known* function key (`Fn::<name>`, `Ref`,
/// `Condition`, or an `Fn::ForEach::` loop key). Only known names are skipped -
/// a single-key object whose key merely starts with `Fn::` (e.g. a map entry
/// literally named `Fn::Custom`) is plain data and must be schema-validated
/// like any other object.
fn is_intrinsic_key(key: &str) -> bool {
    INTRINSIC_FN_PATH_SEGMENTS.contains(&key)
        || key == FN_REF
        || key == FN_CONDITION
        || key.starts_with(FN_FOR_EACH_KEY_PREFIX)
}

fn is_unresolved_intrinsic(val: &serde_json::Value) -> bool {
    let Some(obj) = val.as_object() else { return false };
    if obj.len() != 1 {
        return false;
    }
    is_intrinsic_key(obj.keys().next().unwrap())
}

fn is_unresolved_value_marker(value: &serde_json::Value) -> bool {
    is_json_marker_object(value)
}

fn schema_value_scenarios_json_shared(
    model: &SemanticModel,
    resource_id: &str,
    property_path: &str,
) -> Arc<Vec<(serde_json::Value, HashMap<String, bool>)>> {
    if property_path == KEY_PROPERTIES {
        model.resolve_properties_json_scenarios_preserving_markers_shared(resource_id)
    } else {
        model.resolve_scenarios_json_shared(resource_id, property_path)
    }
}

fn condition_context_matches_scenario(
    m: &Arc<SemanticModel>,
    context: Option<&str>,
    scenario: &HashMap<String, bool>,
) -> bool {
    let Some(context) = context else {
        return true;
    };
    let mut combined = scenario.clone();
    for assumption in context.split(',') {
        let (condition, expected) = assumption.strip_prefix('!').map_or((assumption, true), |name| (name, false));
        if let Some(actual) = combined.insert(condition.to_string(), expected)
            && actual != expected
        {
            return false;
        }
    }
    is_satisfiable(m, &combined)
}

fn source_path_matches_effective_property(source_path: &str, prop_path: &str) -> bool {
    let Some(effective_path) = effective_path_from_scenario_source_path(source_path) else {
        return false;
    };
    let candidate_segments: Vec<&str> = effective_path.split('.').collect();
    let property_segments: Vec<&str> = prop_path.split('.').collect();
    candidate_segments.len() >= property_segments.len()
        && property_segments.iter().zip(candidate_segments).all(|(property, candidate)| {
            property == &candidate || (*property == "{}" && candidate.parse::<usize>().is_ok())
        })
}

/// Whether the authored value at `prop_path` reads a caller-overridable template
/// parameter in the current condition scenario. Reference edges retain nested
/// intrinsic paths and branch assumptions, so a parameter in one `Fn::If`
/// branch does not hide a deterministic violation in the other branch.
fn value_depends_on_parameter_in_scenario(
    m: &Arc<SemanticModel>,
    rid: &str,
    prop_path: &str,
    scenario: &HashMap<String, bool>,
) -> bool {
    m.graph.outgoing_edges(rid).any(|edge| {
        let is_unresolved_template_parameter =
            m.parameters.contains_key(&edge.target) && !m.parameter_has_override(&edge.target);
        let is_pseudo_parameter = edge.target != PSEUDO_NO_VALUE && PSEUDO_PARAMETERS.contains(&edge.target.as_str());
        source_path_matches_effective_property(&edge.source_path, prop_path)
            && (is_unresolved_template_parameter || is_pseudo_parameter)
            && condition_context_matches_scenario(m, edge.condition_context.as_deref(), scenario)
    })
}

fn value_depends_on_overridable_template_parameter_in_scenario(
    m: &Arc<SemanticModel>,
    rid: &str,
    prop_path: &str,
    scenario: &HashMap<String, bool>,
) -> bool {
    m.graph.outgoing_edges(rid).any(|edge| {
        source_path_matches_effective_property(&edge.source_path, prop_path)
            && m.parameters.contains_key(&edge.target)
            && !m.parameter_has_override(&edge.target)
            && condition_context_matches_scenario(m, edge.condition_context.as_deref(), scenario)
    })
}

fn defer_value_constraints(
    m: &Arc<SemanticModel>,
    rid: &str,
    prop_path: &str,
    val: &serde_json::Value,
    scenario: &HashMap<String, bool>,
) -> bool {
    if m.scenario_uses_pseudo_parameter(rid, prop_path, scenario)
        || value_depends_on_parameter_in_scenario(m, rid, prop_path, scenario)
    {
        return true;
    }

    let mut pending = vec![(prop_path.to_string(), val)];
    while let Some((path, candidate)) = pending.pop() {
        if is_unresolved_intrinsic(candidate)
            || (m.is_from_intrinsic(rid, &path)
                && coerce_to_string(candidate).is_some_and(|value| value.contains("${")))
        {
            return true;
        }

        match candidate {
            serde_json::Value::Array(items) => {
                pending.extend(
                    items
                        .iter()
                        .enumerate()
                        .map(|(index, item)| (append_property_path(&path, &index.to_string()), item)),
                );
            }
            serde_json::Value::Object(properties) => {
                pending
                    .extend(properties.iter().map(|(property, value)| (append_property_path(&path, property), value)));
            }
            _ => {}
        }
    }
    false
}

pub fn validate_all_resources(
    store: &CompiledSchemaStore,
    model: &Arc<SemanticModel>,
    region: Option<&str>,
) -> Vec<Diagnostic> {
    reset_scenario_filter();
    reset_schema_budget_exhaustions();
    let mut out = Vec::new();
    let relevant: HashSet<&str> = model.resources_by_type.keys().map(String::as_str).collect();

    validate_lifecycle(&mut out, store, model);
    validate_lambda_timeout_without_capacity_provider(&mut out, model);

    for rtype in &relevant {
        // Custom resources, modules, and SAM resources (rewritten by the SAM
        // transform before deployment) are not region-scoped provider types, so
        // the region check skips them - CloudFormation validates the
        // post-transform template.
        if rtype.ends_with("::MODULE") || rtype.starts_with("Custom::") || rtype.starts_with(SAM_SERVERLESS_TYPE_PREFIX)
        {
            continue;
        }

        // Only flag a genuine regional provider type that is absent in the target
        // region. A type that appears in no region's map at all (e.g. an empty or
        // transform-generated placeholder type) is not a region-availability
        // problem and must not be reported here, or good templates regress. With
        // no region configured the type is validated against the union of all
        // regions: available if it exists in any region, so a type known in some
        // region is never flagged - the availability check only runs for a
        // configured region.
        if let Some(region) = region
            && store.is_known_in_any_region(rtype)
            && !store.is_available_in_region(rtype, region)
        {
            for rid in model.resources_of_type(rtype) {
                // A resource guarded by a Condition that cannot hold in the target
                // region is never created there, so its type's absence in that
                // region is not an error. The satisfiability check pins
                // AWS::Region to the target region and asks whether the condition
                // can hold there, so a condition like
                // `!Equals [AWS::Region, us-east-1]` is unsatisfiable at any other
                // region and the finding is skipped - even at the DEFAULT region,
                // where AWS::Region is otherwise a free SAT variable.
                if let Some(res) = model.resources.get(rid.as_str())
                    && let Some(cond) = res.condition.as_deref()
                    && !model.conditions.is_satisfiable_in_region(&[(cond.to_string(), true)], region)
                {
                    continue;
                }
                // Report the region-availability message at the Type node
                // (a Fatal F3006 here).
                out.push(build_diagnostic(
                    "F3006",
                    &format!("Resource type '{}' does not exist in '{}'", rtype, region),
                    model,
                    rid,
                    KEY_TYPE,
                    None,
                ));
            }
            continue;
        }

        let Some(schema) = store.get(rtype) else {
            continue;
        };
        for rid in model.resources_of_type(rtype) {
            let Some(res) = model.resources.get(rid.as_str()) else {
                continue;
            };
            // A structurally invalid logical ID (non-alphanumeric) is itself a
            // template error; CloudFormation rejects the resource outright before
            // its properties matter, so skip all property-level validation here to
            // avoid surfacing property diagnostics (e.g. format checks) for a
            // resource that cannot be created.
            if !is_valid_logical_id(rid) {
                continue;
            }
            // AWS::Serverless::* resources are rewritten by the SAM transform
            // before deployment, so their authored form does not have to satisfy
            // the raw resource schema (required properties, etc. are supplied or
            // relaxed during expansion). Validating the pre-transform shape would
            // flag requirements the transform fills in.
            if rtype.starts_with(SAM_SERVERLESS_TYPE_PREFIX) {
                continue;
            }
            validate_resource(&mut out, store, model, rid, res, schema, region);
            validate_extensions(&mut out, store, model, rid, res);
        }
    }
    drain_schema_budget_exhaustions(model);
    out
}

/// CloudFormation logical IDs must be alphanumeric (`[A-Za-z0-9]+`). A resource
/// whose ID violates this is rejected outright, so property-level schema checks
/// against it would be noise.
fn is_valid_logical_id(rid: &str) -> bool {
    !rid.is_empty() && rid.bytes().all(|b| b.is_ascii_alphanumeric())
}

pub fn enrich_schema_context(diagnostics: &mut [Diagnostic], store: &CompiledSchemaStore, model: &Arc<SemanticModel>) {
    reset_scenario_filter();
    for d in diagnostics.iter_mut() {
        if d.phase != Some(Phase::Schema) {
            continue;
        }
        let Some(rid) = d.resource_logical_id().map(String::from) else {
            continue;
        };
        let Some(res) = model.resources.get(rid.as_str()) else {
            continue;
        };
        let Some(schema) = store.get(&res.resource_type) else {
            continue;
        };

        if d.documentation_url.is_none() {
            if let Some(ref url) = schema.documentation_url {
                d.documentation_url = Some(url.clone());
            } else if let Some(ref url) = schema.source_url {
                d.documentation_url = Some(url.clone());
            }
        }

        if let Some(source) = describe_resolution(model, &rid, d.property_path.as_deref().unwrap_or("")) {
            let ctx = d.context.get_or_insert_with(|| ViolationContext {
                actual_value: None,
                expected_constraint: None,
                property: None,
                lifecycle: None,
                resolution_source: None,
                extra: None,
            });
            if ctx.resolution_source.is_none() {
                ctx.resolution_source = Some(source);
            }
        }

        let pp = d.property_path.as_deref().unwrap_or("");
        let prop_path = pp.strip_prefix("Properties.").unwrap_or(pp);
        let prop_schema = find_prop_schema_deep(prop_path, schema);

        macro_rules! ensure_ctx {
            ($d:expr) => {
                $d.context.get_or_insert_with(|| ViolationContext {
                    actual_value: None,
                    expected_constraint: None,
                    property: None,
                    lifecycle: None,
                    resolution_source: None,
                    extra: None,
                })
            };
        }

        match d.rule_id.as_str() {
            "F3012" => {
                if let Some(ps) = prop_schema
                    && let Some(ref pt) = ps.prop_type
                {
                    ensure_ctx!(d).expected_constraint = Some(pt.primary().unwrap_or("unknown").to_string());
                }
            }
            "F3031" => {
                if let Some(ps) = prop_schema
                    && let Some(ref pat) = ps.pattern
                {
                    ensure_ctx!(d).expected_constraint = Some(pat.clone());
                }
            }
            "F3034" => {
                if let Some(ps) = prop_schema {
                    let ctx = ensure_ctx!(d);
                    if let Some(v) = ps.minimum {
                        ctx.extra
                            .get_or_insert_with(HashMap::new)
                            .entry("minimum".into())
                            .or_insert_with(|| serde_json::json!(v).into());
                    }
                    if let Some(v) = ps.maximum {
                        ctx.extra
                            .get_or_insert_with(HashMap::new)
                            .insert("maximum".into(), serde_json::json!(v).into());
                    }
                    if let Some(v) = ps.exclusive_minimum {
                        ctx.extra
                            .get_or_insert_with(HashMap::new)
                            .insert("exclusive_minimum".into(), serde_json::json!(v).into());
                    }
                    if let Some(v) = ps.exclusive_maximum {
                        ctx.extra
                            .get_or_insert_with(HashMap::new)
                            .insert("exclusive_maximum".into(), serde_json::json!(v).into());
                    }
                }
            }
            "F3033" => {
                if let Some(ps) = prop_schema {
                    let ctx = ensure_ctx!(d);
                    if let Some(v) = ps.min_length {
                        ctx.extra
                            .get_or_insert_with(HashMap::new)
                            .insert("min_length".into(), serde_json::json!(v).into());
                    }
                    if let Some(v) = ps.max_length {
                        ctx.extra
                            .get_or_insert_with(HashMap::new)
                            .insert("max_length".into(), serde_json::json!(v).into());
                    }
                }
            }
            "F3032" => {
                if let Some(ps) = prop_schema {
                    let ctx = ensure_ctx!(d);
                    if let Some(v) = ps.min_items {
                        ctx.extra
                            .get_or_insert_with(HashMap::new)
                            .insert("min_items".into(), serde_json::json!(v).into());
                    }
                    if let Some(v) = ps.max_items {
                        ctx.extra
                            .get_or_insert_with(HashMap::new)
                            .insert("max_items".into(), serde_json::json!(v).into());
                    }
                }
            }
            "F3002" if d.message.starts_with("Additional properties are not allowed") => {
                let mut allowed: Vec<&str> = schema.properties.keys().map(|s| s.as_str()).collect();
                allowed.sort();
                ensure_ctx!(d)
                    .extra
                    .get_or_insert_with(HashMap::new)
                    .insert("allowed_properties".into(), serde_json::json!(allowed).into());
            }
            "W9009" => {
                ensure_ctx!(d).lifecycle = Some("deprecated".into());
            }
            "I9001" => {
                let ctx = ensure_ctx!(d);
                let lifecycle = if schema.create_only_properties.iter().any(|pointer| pointer == prop_path) {
                    Some("create-only")
                } else if schema.conditional_create_only_properties.iter().any(|pointer| pointer == prop_path) {
                    Some("conditional-create-only")
                } else {
                    None
                };
                ctx.lifecycle = lifecycle.map(String::from);
                if let Some(ref rs) = schema.replacement_strategy {
                    ctx.extra
                        .get_or_insert_with(HashMap::new)
                        .insert("replacement_strategy".into(), serde_json::json!(rs).into());
                }
            }
            "W9054" => {
                ensure_ctx!(d).lifecycle = Some("write-only".into());
            }
            _ => {}
        }
    }
    // Drain any budget exhaustions recorded by schema-local functions (e.g.
    // depth-limited matching) during the context enrichment pass.
    drain_schema_budget_exhaustions(model);
}

pub fn enrich_schema_context_standalone(diagnostics: &mut [Diagnostic], model: &Arc<SemanticModel>) {
    let store = CompiledSchemaStore::new();
    enrich_schema_context(diagnostics, &store, model);
}

/// Continues a property-path lookup into `resolved`, or returns it when the path
/// ends here. When resolution had to build an effective schema (a `$ref` with
/// constraints of its own), the sub-schema is cloned out of it so the result does
/// not borrow from the temporary.
fn descend<'a>(
    resolved: Cow<'a, PropSchema>,
    rest: Option<&str>,
    defs: &'a HashMap<String, PropSchema>,
) -> Option<Cow<'a, PropSchema>> {
    let Some(rest) = rest else {
        return Some(resolved);
    };
    let mut segments = rest.splitn(2, '.');
    let next = segments.next()?;
    let remaining = segments.next().filter(|value| !value.is_empty());
    let enters_array_item = next == "{}" || next.parse::<usize>().is_ok();
    match resolved {
        Cow::Borrowed(schema) if enters_array_item => descend(schema.items.as_deref()?.resolve(defs), remaining, defs),
        Cow::Owned(schema) if enters_array_item => {
            let item = *schema.items?;
            let resolved_item = item.resolve(defs).into_owned();
            descend(Cow::Owned(resolved_item), remaining, defs)
        }
        Cow::Borrowed(schema) => find_prop_schema(rest, &schema.properties, defs),
        Cow::Owned(schema) => {
            find_prop_schema(rest, &schema.properties, defs).map(|found| Cow::Owned(found.into_owned()))
        }
    }
}

fn find_prop_schema<'a>(
    path: &str,
    props: &'a HashMap<String, PropSchema>,
    defs: &'a HashMap<String, PropSchema>,
) -> Option<Cow<'a, PropSchema>> {
    let mut segments = path.splitn(2, '.');
    let top = segments.next()?;
    let rest = segments.next().filter(|r| !r.is_empty());

    if let Some(ps) = props.get(top) {
        return descend(ps.resolve(defs), rest, defs);
    }
    for (pat, ps) in props.iter() {
        if compile_pattern(pat).is_some_and(|re| re.is_match(top)) {
            return descend(ps.resolve(defs), rest, defs);
        }
    }
    None
}

pub(crate) fn find_prop_schema_deep<'a>(path: &str, schema: &'a CompiledSchema) -> Option<Cow<'a, PropSchema>> {
    if let Some(ps) = find_prop_schema(path, &schema.properties, &schema.definitions) {
        return Some(ps);
    }
    for sub in schema.one_of.iter().chain(schema.any_of.iter()).chain(schema.all_of.iter()) {
        if let Some(ps) = find_prop_schema(path, &sub.properties, &schema.definitions) {
            return Some(ps);
        }
    }
    for ite in &schema.if_then_else {
        if let Some(ref then_s) = ite.then_schema
            && let Some(ps) = find_prop_schema(path, &then_s.properties, &schema.definitions)
        {
            return Some(ps);
        }
        if let Some(ref else_s) = ite.else_schema
            && let Some(ps) = find_prop_schema(path, &else_s.properties, &schema.definitions)
        {
            return Some(ps);
        }
    }
    None
}

/// Resolves a schema lifecycle pointer (a dotted property path such as
/// `Source.Decryption.Url`, where `*` denotes an array element) against the
/// resource's resolved properties, returning the pointer when that leaf is
/// actually set in the template and `None` otherwise.
///
/// Lifecycle pointer lists frequently address a nested sub-property while the
/// top-level parent is a required, non-deprecated block; keying only off the
/// parent's presence would flag correct templates. The array-wildcard token is
/// translated to the resolver's `{}` form so a deprecated leaf inside any array
/// element is detected.
fn present_lifecycle_pointer(m: &Arc<SemanticModel>, rid: &str, base: &str, pointer: &str) -> Option<String> {
    let resolver_path = pointer.replace(".*.", ".{}.");
    m.resolve_deep(rid, &format!("{}.{}", base, resolver_path)).map(|_| pointer.to_string())
}

fn validate_resource(
    out: &mut Vec<Diagnostic>,
    store: &CompiledSchemaStore,
    m: &Arc<SemanticModel>,
    rid: &str,
    res: &ResolvedResource,
    schema: &CompiledSchema,
    region: Option<&str>,
) {
    let first_resource_diagnostic = out.len();
    let base = KEY_PROPERTIES;
    let defs = &schema.definitions;

    if m.is_authored_ref_at(rid, base, PSEUDO_NO_VALUE) {
        let mut actual_value = serde_json::Map::new();
        actual_value.insert(FN_REF.to_string(), serde_json::Value::String(PSEUDO_NO_VALUE.to_string()));
        let mut diagnostic = build_diagnostic(
            "F3012",
            &format!("{{'Ref': '{}'}} is not of type 'object'", PSEUDO_NO_VALUE),
            m,
            rid,
            base,
            None,
        );
        diagnostic.context = Some(ViolationContext {
            actual_value: Some(serde_json::Value::Object(actual_value).into()),
            expected_constraint: Some("object".to_string()),
            property: None,
            lifecycle: None,
            resolution_source: None,
            extra: None,
        });
        out.push(diagnostic);
    }

    // Lifecycle pointers (deprecated/create-only/write-only) address a specific
    // property, which for many resources is a nested sub-property (e.g. MediaConnect
    // Flow deprecates only `Source.Decryption.Url`, never the required `Source`
    // itself). Matching on the leaf's actual presence - not merely the top-level
    // parent's - is required to avoid flagging correct templates.
    for dp in &schema.deprecated_properties {
        if let Some(pointer) = present_lifecycle_pointer(m, rid, base, dp) {
            out.push(build_diagnostic(
                "W9009",
                &format!("Property '{}' is deprecated", pointer),
                m,
                rid,
                &format!("{}.{}", base, pointer),
                None,
            ));
        }
    }

    for cp in &schema.create_only_properties {
        if let Some(pointer) = present_lifecycle_pointer(m, rid, base, cp) {
            out.push(build_diagnostic(
                "I9001",
                &format!("Property '{}' is create-only; updating it will cause resource replacement", pointer),
                m,
                rid,
                &format!("{}.{}", base, pointer),
                None,
            ));
        }
    }

    for conditional_pointer in &schema.conditional_create_only_properties {
        // Unconditional list takes precedence: skip if already reported above.
        if schema.create_only_properties.contains(conditional_pointer) {
            continue;
        }
        if let Some(pointer) = present_lifecycle_pointer(m, rid, base, conditional_pointer) {
            out.push(build_diagnostic(
                "I9001",
                &format!(
                    "Property '{}' is conditionally create-only; updating it may cause resource replacement",
                    pointer
                ),
                m,
                rid,
                &format!("{}.{}", base, pointer),
                None,
            ));
        }
    }

    for wo in &schema.write_only_properties {
        for edge in m.graph.incoming(rid) {
            if let RefKind::GetAtt { attr } = &edge.kind
                && attr == wo
                && edge.source_resource.starts_with("__output__")
            {
                let output_name = edge.source_resource.strip_prefix("__output__").unwrap_or(&edge.source_resource);
                out.push(build_diagnostic(
                    "W9054",
                    &format!("Write-only property '{}' of '{}' is referenced in output '{}'", wo, rid, output_name),
                    m,
                    rid,
                    &format!("{}.{}", base, wo),
                    None,
                ));
            }
        }
    }

    // A macro-owned Properties block has no statically complete key set. A
    // direct AWS::NoValue reference is already reported above as a type error,
    // so neither case should cascade into missing-required diagnostics.
    let key_scenarios = if res.properties_dynamic { Vec::new() } else { resource_property_key_scenarios(m, rid, res) };
    for (actual_keys, conds) in &key_scenarios {
        let scenario = if conds.is_empty() { None } else { Some(conds) };
        validate_object_keys_inner(
            out,
            m,
            rid,
            &res.resource_type,
            &schema.properties,
            defs,
            &schema.required,
            schema.additional_properties,
            &HashMap::new(),
            &schema.dependent_required,
            &schema.dependent_excluded,
            &schema.schema_dependencies,
            &schema.required_or,
            &schema.required_xor,
            &schema.all_of,
            &schema.any_of,
            &schema.one_of,
            actual_keys,
            base,
            scenario,
        );
    }

    for prop_name in res.properties.keys() {
        let Some(prop_schema) = schema.properties.get(prop_name) else {
            continue;
        };
        let resolved = prop_schema.resolve(defs);
        let prop_path = format!("{}.{}", base, prop_name);
        validate_prop(out, store, m, rid, &res.resource_type, &prop_path, &resolved, defs, region);
    }

    // Also validate properties that exist only inside conditional branches -
    // when Properties is wrapped in Fn::If, res.properties has only the
    // synthetic "Fn::If" key so the loop above would miss per-branch props.
    let branch_property_names: HashSet<String> =
        key_scenarios.iter().flat_map(|(keys, _)| keys.iter().cloned()).collect();
    for prop_name in &branch_property_names {
        if res.properties.contains_key(prop_name) {
            continue;
        }
        let Some(prop_schema) = schema.properties.get(prop_name) else {
            continue;
        };
        let resolved = prop_schema.resolve(defs);
        let prop_path = format!("{}.{}", base, prop_name);
        validate_prop(out, store, m, rid, &res.resource_type, &prop_path, &resolved, defs, region);
    }

    validate_conditional_branches(out, m, rid, &res.resource_type, &schema.if_then_else, defs, base, &key_scenarios, 0);
    suppress_redundant_port_pair_findings(out, first_resource_diagnostic, m);
}

fn diagnostic_parent_path(diagnostic: &Diagnostic) -> Option<&str> {
    diagnostic.property_path.as_deref()?.rsplit_once('.').map(|(parent, _)| parent)
}

fn diagnostic_worlds_overlap(
    model: &Arc<SemanticModel>,
    left: Option<&HashMap<String, bool>>,
    right: Option<&HashMap<String, bool>>,
) -> bool {
    let empty = HashMap::new();
    try_merge_assignments(left.unwrap_or(&empty), right.unwrap_or(&empty))
        .is_some_and(|world| is_satisfiable(model, &world))
}

fn is_tcp_udp_port_range_failure(diagnostic: &Diagnostic) -> bool {
    diagnostic.rule_id == "F3034"
        && diagnostic
            .context
            .as_ref()
            .and_then(|context| context.extra.as_ref())
            .and_then(|extra| extra.get("minimum"))
            .is_some_and(|minimum| minimum.as_i64() == Some(0))
}

fn suppress_redundant_port_pair_findings(
    diagnostics: &mut Vec<Diagnostic>,
    first_resource_diagnostic: usize,
    model: &Arc<SemanticModel>,
) {
    let mut resource_diagnostics = diagnostics.split_off(first_resource_diagnostic);
    let protocol_range_failures: Vec<_> = resource_diagnostics
        .iter()
        .filter(|diagnostic| is_tcp_udp_port_range_failure(diagnostic))
        .filter_map(|diagnostic| {
            Some((diagnostic_parent_path(diagnostic)?.to_string(), diagnostic.condition_scenario.clone()))
        })
        .collect();
    resource_diagnostics.retain(|diagnostic| {
        if diagnostic.rule_id != "E3688" {
            return true;
        }
        let Some(parent) = diagnostic_parent_path(diagnostic) else { return true };
        !protocol_range_failures.iter().any(|(failure_parent, failure_world)| {
            parent == failure_parent
                && diagnostic_worlds_overlap(model, diagnostic.condition_scenario.as_ref(), failure_world.as_ref())
        })
    });
    diagnostics.extend(resource_diagnostics);
}

/// The distinct template-condition assignments under which a conditional must
/// be decided: one per reachable combination of the properties its condition
/// inspects. A condition over unconditional properties yields the single
/// ambient assignment.
fn attach_condition_world_to_diagnostics(
    diagnostics: &mut [Diagnostic],
    model: &SemanticModel,
    resource_id: &str,
    world: &HashMap<String, bool>,
) {
    let Some(condition_scenario) = condition_map(world) else {
        return;
    };
    for diagnostic in diagnostics {
        if diagnostic.condition_scenario.is_some() {
            continue;
        }
        if let Some(property_path) = diagnostic.property_path.as_deref() {
            let source_path = model
                .scenario_source_path(resource_id, property_path, world)
                .unwrap_or_else(|| property_path.to_string());
            diagnostic.location = Some(model.resource_span(resource_id, &source_path));
        }
        diagnostic.condition_scenario = Some(condition_scenario.clone());
    }
}

fn is_multiaz_db_cluster_rule(resource_type: &str, diagnostic_rule: Option<&DiagnosticRule>) -> bool {
    resource_type == RDS_DB_CLUSTER_TYPE && diagnostic_rule.is_some_and(|rule| rule.rule_id == RDS_MULTI_AZ_RULE_ID)
}

fn conditional_operation_selector_properties(
    resource_type: &str,
    diagnostic_rule: Option<&DiagnosticRule>,
) -> &'static [&'static str] {
    if is_multiaz_db_cluster_rule(resource_type, diagnostic_rule) { RDS_CLUSTER_RESTORE_PROPERTIES } else { &[] }
}

fn is_multiaz_db_cluster_restore_world(
    resource_type: &str,
    effective_keys: &[String],
    diagnostic_rule: Option<&DiagnosticRule>,
) -> bool {
    is_multiaz_db_cluster_rule(resource_type, diagnostic_rule)
        && effective_keys.iter().any(|key| RDS_CLUSTER_RESTORE_PROPERTIES.contains(&key.as_str()))
}

fn multiaz_restore_required_exclusions(is_restore: bool, effective_keys: &[String]) -> &'static [&'static str] {
    if !is_restore {
        return &[];
    }
    // Restore APIs inherit omitted storage settings, but explicit provisioned storage still requires Iops.
    if effective_keys.iter().any(|property| property == "StorageType") {
        RDS_RESTORE_INHERITED_REQUIRED_PROPERTIES
    } else {
        RDS_RESTORE_INHERITED_STORAGE_REQUIRED_PROPERTIES
    }
}

#[allow(clippy::too_many_arguments)]
fn validate_conditional_branches(
    out: &mut Vec<Diagnostic>,
    model: &Arc<SemanticModel>,
    resource_id: &str,
    resource_type: &str,
    conditionals: &[IfThenElse],
    definitions: &HashMap<String, PropSchema>,
    base_path: &str,
    key_scenarios: &[(Vec<String>, HashMap<String, bool>)],
    depth: usize,
) {
    // A macro can supply the entire property set. There is no known object to test in that case.
    if key_scenarios.is_empty() {
        return;
    }
    if depth > MAX_MATCH_DEPTH {
        model.record_budget_exhaustion(BudgetKind::SchemaMatchDepth);
        return;
    }
    for conditional in conditionals {
        if conditional.condition.states_nothing() {
            continue;
        }
        let operation_selector_properties =
            conditional_operation_selector_properties(resource_type, conditional.diagnostic_rule.as_ref());
        let nonempty_worlds = operation_selector_properties
            .is_empty()
            .then(|| nonempty_array_condition_worlds(model, resource_id, base_path, &conditional.condition))
            .flatten();
        let assignments = match nonempty_worlds {
            Some(worlds) => worlds,
            None => {
                let Some(worlds) = conditional_scenario_assignments(
                    model,
                    resource_id,
                    &conditional.condition,
                    base_path,
                    operation_selector_properties,
                ) else {
                    continue;
                };
                worlds.into_iter().map(|world| (world, None)).collect()
            }
        };
        for (assignment, proven_state) in assignments {
            for (effective_keys, world) in
                resource_property_key_worlds_under_assignment(model, resource_id, base_path, key_scenarios, &assignment)
            {
                let diagnostics_before_world = out.len();
                let _scenario_filter_scope = ScenarioFilterScope::enter(world.clone());
                let is_multiaz_restore = is_multiaz_db_cluster_restore_world(
                    resource_type,
                    &effective_keys,
                    conditional.diagnostic_rule.as_ref(),
                );
                let selected_branch = match proven_state.unwrap_or_else(|| {
                    condition_match_state_at(
                        &conditional.condition,
                        &effective_keys,
                        model,
                        resource_id,
                        definitions,
                        base_path,
                    )
                }) {
                    ConditionMatchState::ProvenTrue => &conditional.then_schema,
                    ConditionMatchState::ProvenFalse => &conditional.else_schema,
                    ConditionMatchState::Unknown => continue,
                };
                let Some(branch) = selected_branch else {
                    continue;
                };
                if conditional.enforce_full_branch {
                    validate_sub(
                        out,
                        model,
                        resource_id,
                        resource_type,
                        &effective_keys,
                        branch,
                        definitions,
                        base_path,
                        depth,
                    );
                } else {
                    let required_exclusions = multiaz_restore_required_exclusions(is_multiaz_restore, &effective_keys);
                    let resolved_branch = branch.resolve(definitions);
                    validate_bundled_conditional_constraints(
                        out,
                        model,
                        resource_id,
                        resource_type,
                        &effective_keys,
                        &resolved_branch,
                        definitions,
                        base_path,
                        conditional.diagnostic_rule.as_ref(),
                        required_exclusions,
                    );
                    if !resolved_branch.if_then_else.is_empty() {
                        let nested_key_scenarios = [(effective_keys.clone(), world.clone())];
                        validate_conditional_branches(
                            out,
                            model,
                            resource_id,
                            resource_type,
                            &resolved_branch.if_then_else,
                            definitions,
                            base_path,
                            &nested_key_scenarios,
                            depth + 1,
                        );
                    }
                }
                apply_diagnostic_rule(out, diagnostics_before_world, conditional.diagnostic_rule.as_ref());
                attach_condition_world_to_diagnostics(&mut out[diagnostics_before_world..], model, resource_id, &world);
            }
        }
    }
}

/// For a required nonempty array, the first surviving item decides the predicate.
/// Enumerating the remaining items multiplies worlds without changing that decision.
fn nonempty_array_condition_worlds(
    model: &Arc<SemanticModel>,
    resource_id: &str,
    base_path: &str,
    condition: &ConditionSchema,
) -> Option<Vec<(HashMap<String, bool>, Option<ConditionMatchState>)>> {
    let [name] = condition.required.as_slice() else { return None };
    let property = condition.properties.get(name)?;
    if condition.properties.len() != 1
        || property.min_items != Some(1)
        || !property.prop_type.as_ref()?.names().eq(["array"])
    {
        return None;
    }
    let mut other_tests = condition.clone();
    other_tests.properties.clear();
    other_tests.required.clear();
    let mut other_constraints = property.clone();
    other_constraints.min_items = None;
    other_constraints.prop_type = None;
    if !other_tests.states_nothing() || other_constraints.constrains_value() {
        return None;
    }
    let seed = active_scenario_filter(model, resource_id)?;
    let path = append_property_path(base_path, name);
    let root = model.resolve_unexpanded(resource_id, &path)?;
    let mut pending = vec![(root, seed)];
    let mut worlds = Vec::new();
    while let Some((value, mut empty)) = pending.pop() {
        if worlds.len() + pending.len() >= MAX_GROUP_SCENARIO_ASSIGNMENTS {
            return None;
        }
        let nonempty = match value {
            ResolvedValue::Conditional { condition, if_true, if_false } => {
                for (selected, branch) in [(true, if_true), (false, if_false)] {
                    let mut world = empty.clone();
                    if world.insert(condition.clone(), selected).is_none_or(|old| old == selected) {
                        pending.push((*branch, world));
                    }
                }
                continue;
            }
            ResolvedValue::Concrete { value } => !value.as_array()?.is_empty(),
            ResolvedValue::List { items } => {
                let members = classify_members(&items);
                let mut present = members.iter().any(|member| member.presence == MemberPresence::Always);
                if !present {
                    for member in members {
                        match member.presence {
                            MemberPresence::Never => continue,
                            MemberPresence::When(literals) if literals.len() == 1 => {
                                let (condition, selected) = &literals[0];
                                if let Some(previous) = empty.get(condition) {
                                    if previous == selected {
                                        present = true;
                                        break;
                                    }
                                } else {
                                    if worlds.len() >= MAX_GROUP_SCENARIO_ASSIGNMENTS {
                                        return None;
                                    }
                                    let mut first_present = empty.clone();
                                    first_present.insert(condition.clone(), *selected);
                                    worlds.push((first_present, Some(ConditionMatchState::ProvenTrue)));
                                    empty.insert(condition.clone(), !selected);
                                }
                            }
                            _ => return None,
                        }
                    }
                }
                present
            }
            _ => return None,
        };
        let state = if nonempty { ConditionMatchState::ProvenTrue } else { ConditionMatchState::ProvenFalse };
        worlds.push((empty, Some(state)));
    }
    Some(worlds)
}

fn conditional_scenario_assignments(
    m: &Arc<SemanticModel>,
    rid: &str,
    condition: &ConditionSchema,
    base_path: &str,
    operation_selector_properties: &[&str],
) -> Option<Vec<HashMap<String, bool>>> {
    let mut paths = BTreeSet::new();
    collect_condition_property_paths(condition, base_path, &mut paths);
    paths.extend(operation_selector_properties.iter().map(|property| append_property_path(base_path, property)));
    if base_path == KEY_PROPERTIES && paths.remove(KEY_PROPERTIES) {
        // A predicate on the entire properties object can depend on any of its fields.
        if let Some(resource) = m.resources.get(rid) {
            paths.extend(resource.properties.keys().map(|property| append_property_path(base_path, property)));
        }
    }
    let refs: Vec<&str> = paths.iter().map(String::as_str).collect();
    property_scenario_assignments(m, rid, &refs)
}

fn collect_condition_property_paths(condition: &ConditionSchema, base_path: &str, paths: &mut BTreeSet<String>) {
    paths.extend(
        condition
            .properties
            .keys()
            .chain(&condition.required)
            .chain(&condition.absent)
            .map(|property| append_property_path(base_path, property)),
    );
    if condition.value_schema.is_some() {
        paths.insert(base_path.to_string());
    }
    for sub_condition in condition.all_of.iter().chain(condition.any_of.iter()).chain(condition.one_of.iter()) {
        collect_condition_property_paths(sub_condition, base_path, paths);
    }
    if let Some(negated) = &condition.not {
        collect_condition_property_paths(negated, base_path, paths);
    }
}

fn validate_list_item_requirements(
    out: &mut Vec<Diagnostic>,
    model: &Arc<SemanticModel>,
    rid: &str,
    property_path: &str,
    schema: &PropSchema,
) {
    let wildcard =
        property_path.split_once(".{}.").or_else(|| property_path.strip_suffix(".{}").map(|list_path| (list_path, "")));
    if let Some((list_path, suffix)) = wildcard {
        // Resolve each authored index once. The concrete path retains the
        // conditions of every enclosing list without crossing sibling branches.
        let members = model.resolve_list_member_scenarios_shared(rid, list_path);
        let indices: BTreeSet<_> = members.iter().map(|member| member.index).collect();
        for index in indices {
            let item_path = if suffix.is_empty() {
                format!("{list_path}.{index}")
            } else {
                format!("{list_path}.{index}.{suffix}")
            };
            validate_list_item_requirements(out, model, rid, &item_path, schema);
        }
        return;
    }

    validate_nested_required_properties(out, model, rid, property_path, &schema.required);
    if schema.required_or.is_empty() && schema.required_xor.is_empty() {
        return;
    }
    for (value, branch) in outer_resolved_scenarios(model, rid, property_path) {
        let Some(keys) = resolved_object_keys(&value) else {
            continue;
        };
        let Some(conditions) = merged_scenario_filter(&branch) else {
            continue;
        };
        let _scope = ScenarioFilterScope::enter(conditions);
        validate_required_groups(out, model, rid, &keys, &schema.required_or, &schema.required_xor, property_path);
    }
}

fn validate_required_groups(
    out: &mut Vec<Diagnostic>,
    m: &Arc<SemanticModel>,
    rid: &str,
    actual_keys: &[String],
    required_or: &[String],
    required_xor: &[String],
    base_path: &str,
) {
    if required_or.is_empty() && required_xor.is_empty() {
        return;
    }

    // Collect scenario assignments for group evaluation.
    // When an active SCENARIO_FILTER exists (inside validate_sub_under_assignment
    // for oneOf/anyOf branch matching), it seeds the expansion so nested
    // independent conditions are still evaluated across all their worlds
    // relative to the outer constraint.
    let members: Vec<&str> = required_or.iter().chain(required_xor.iter()).map(String::as_str).collect();
    let Some(assignments) = required_group_scenario_assignments(m, rid, &members, base_path) else {
        // Budget exceeded — fall back to targeted proof search that avoids
        // full Cartesian enumeration while still detecting provable violations.
        validate_required_groups_budget_fallback(out, m, rid, actual_keys, required_or, required_xor, base_path);
        return;
    };

    if !required_or.is_empty() {
        for assignment in &assignments {
            let any_present = required_or.iter().any(|property| {
                actual_keys.iter().any(|actual| actual == property)
                    && property_present_under(m, rid, base_path, property, assignment)
            });
            if !any_present {
                let names = required_or.iter().map(|name| format!("'{name}'")).collect::<Vec<_>>().join(", ");
                out.push(build_diagnostic_conditional(
                    "F3058",
                    &format!("One of [{names}] is a required property"),
                    m,
                    rid,
                    base_path,
                    None,
                    assignment_condition_map(assignment),
                ));
            }
        }
    }

    if !required_xor.is_empty() {
        for assignment in &assignments {
            let count = required_xor
                .iter()
                .filter(|property| {
                    actual_keys.iter().any(|actual| actual == property.as_str())
                        && property_present_under(m, rid, base_path, property, assignment)
                })
                .count();
            if count != 1 {
                let names = required_xor.iter().map(|name| format!("'{name}'")).collect::<Vec<_>>().join(", ");
                out.push(build_diagnostic_conditional(
                    "F3014",
                    &format!("Exactly one of [{names}] must be specified"),
                    m,
                    rid,
                    base_path,
                    None,
                    assignment_condition_map(assignment),
                ));
            }
        }
    }
}

/// Finds a concrete condition assignment proving that every authored member is
/// absent. Missing members are already absent and add no constraint. The search
/// explores only null alternatives and backtracks across nested conditionals,
/// so it does not materialize the full product of present and absent worlds.
fn all_members_absent_witness(
    m: &Arc<SemanticModel>,
    rid: &str,
    actual_keys: &[String],
    members: &[String],
    base_path: &str,
) -> Option<HashMap<String, bool>> {
    let seed = active_scenario_filter(m, rid)?;

    let mut alternatives = Vec::new();
    for property in members {
        if !actual_keys.iter().any(|actual| actual == property) {
            continue;
        }
        let property_alternatives = property_presence_alternatives(m, rid, base_path, property, false, &seed);
        if property_alternatives.is_empty() {
            return None;
        }
        alternatives.push(property_alternatives);
    }
    alternatives.sort_by_key(Vec::len);
    let mut merge_attempts = 0;
    compatible_alternative_witness(m, &alternatives, 0, &seed, &mut merge_attempts)
}

/// Finds a concrete condition assignment proving that two distinct authored
/// members are simultaneously present. Exactly-two is sufficient to prove a
/// requiredXor violation and avoids enumerating every other member's state.
fn multiple_members_present_witness(
    m: &Arc<SemanticModel>,
    rid: &str,
    actual_keys: &[String],
    members: &[String],
    base_path: &str,
) -> Option<HashMap<String, bool>> {
    let seed = active_scenario_filter(m, rid)?;

    let present_alternatives: Vec<Vec<HashMap<String, bool>>> = members
        .iter()
        .filter(|property| actual_keys.iter().any(|actual| actual == property.as_str()))
        .map(|property| property_presence_alternatives(m, rid, base_path, property, true, &seed))
        .collect();

    let mut merge_attempts = 0;
    for left in 0..present_alternatives.len() {
        for right in (left + 1)..present_alternatives.len() {
            for left_assignment in &present_alternatives[left] {
                let Some(left_merged) = try_merge_assignments(&seed, left_assignment) else {
                    continue;
                };
                if !assignment_is_proven_satisfiable(m, &left_merged) {
                    continue;
                }
                for right_assignment in &present_alternatives[right] {
                    if merge_attempts >= MAX_GROUP_WITNESS_MERGE_ATTEMPTS {
                        return None;
                    }
                    merge_attempts += 1;
                    let Some(merged) = try_merge_assignments(&left_merged, right_assignment) else {
                        continue;
                    };
                    if assignment_is_proven_satisfiable(m, &merged) {
                        return Some(merged);
                    }
                }
            }
        }
    }
    None
}

/// The active composition assignment plus the resource's own creation
/// condition. A schema violation is actionable only in a world where the
/// resource can exist, so an impossible or unproven seed yields no witness.
fn active_scenario_filter(m: &Arc<SemanticModel>, rid: &str) -> Option<HashMap<String, bool>> {
    let mut seed = SCENARIO_FILTER.with(|filter| filter.borrow().clone().unwrap_or_default());
    if m.resource_condition_is_valid(rid)
        && let Some(condition) = m.resources.get(rid).and_then(|resource| resource.condition.as_ref())
        && let Some(previous) = seed.insert(condition.clone(), true)
        && !previous
    {
        return None;
    }
    assignment_is_proven_satisfiable(m, &seed).then_some(seed)
}

/// Returns the distinct reachable assignments under which one property is
/// present (`want_present`) or absent. Raw scenarios are used so dynamic values
/// still count as present, while only a concrete null represents
/// `AWS::NoValue` absence.
fn property_presence_alternatives(
    m: &Arc<SemanticModel>,
    rid: &str,
    base_path: &str,
    property: &str,
    want_present: bool,
    filter: &HashMap<String, bool>,
) -> Vec<HashMap<String, bool>> {
    if m.scenario_budget_exhausted() {
        return Vec::new();
    }
    let (scenarios, was_curtailed) =
        m.resolve_scenarios_with_limit_shared(rid, &format!("{base_path}.{property}"), MAX_GROUP_PROPERTY_SCENARIOS);
    if was_curtailed && !m.scenario_budget_exhausted() {
        m.record_budget_exhaustion(BudgetKind::SchemaScenarioAssignments);
    }
    let mut alternatives = Vec::new();
    let mut seen = HashSet::new();
    for (value, conditions) in scenarios.iter() {
        let present = !matches!(value, ResolvedValue::Concrete { value } if value.is_null());
        if present != want_present {
            continue;
        }
        let Some(merged) = try_merge_assignments(filter, conditions) else {
            continue;
        };
        if assignment_is_proven_satisfiable(m, &merged) && seen.insert(canonical_assignment(conditions)) {
            alternatives.push(conditions.clone());
        }
    }
    alternatives
}

fn compatible_alternative_witness(
    m: &Arc<SemanticModel>,
    alternatives: &[Vec<HashMap<String, bool>>],
    index: usize,
    assignment: &HashMap<String, bool>,
    merge_attempts: &mut usize,
) -> Option<HashMap<String, bool>> {
    let Some(group) = alternatives.get(index) else {
        return Some(assignment.clone());
    };
    for alternative in group {
        if *merge_attempts >= MAX_GROUP_WITNESS_MERGE_ATTEMPTS {
            return None;
        }
        *merge_attempts += 1;
        let Some(merged) = try_merge_assignments(assignment, alternative) else {
            continue;
        };
        if !assignment_is_proven_satisfiable(m, &merged) {
            continue;
        }
        if let Some(witness) = compatible_alternative_witness(m, alternatives, index + 1, &merged, merge_attempts) {
            return Some(witness);
        }
    }
    None
}

fn assignment_uses_only_defined_conditions(m: &Arc<SemanticModel>, assignment: &HashMap<String, bool>) -> bool {
    assignment.keys().all(|condition| m.conditions.get(condition).is_some())
}

/// A Fatal diagnostic requires an exact satisfiable witness. The condition
/// solver's ordinary boolean API intentionally maps budget exhaustion to
/// `true`; the tri-state API lets proof-producing validation decline to emit
/// when that answer is unknown.
fn assignment_is_proven_satisfiable(m: &Arc<SemanticModel>, assignment: &HashMap<String, bool>) -> bool {
    if assignment.is_empty() {
        return true;
    }
    if !assignment_uses_only_defined_conditions(m, assignment) {
        return false;
    }
    let assumptions: Vec<(String, bool)> = assignment.iter().map(|(name, value)| (name.clone(), *value)).collect();
    matches!(m.conditions.satisfiability(&assumptions), Satisfiability::Satisfiable)
}

/// Targeted proof search for required groups after full world enumeration is
/// curtailed. Each emitted diagnostic carries one reachable violating world;
/// no conclusion depends on scenarios or SAT queries omitted by a budget.
fn validate_required_groups_budget_fallback(
    out: &mut Vec<Diagnostic>,
    m: &Arc<SemanticModel>,
    rid: &str,
    actual_keys: &[String],
    required_or: &[String],
    required_xor: &[String],
    base_path: &str,
) {
    if !required_or.is_empty()
        && let Some(witness) = all_members_absent_witness(m, rid, actual_keys, required_or, base_path)
    {
        let names = required_or.iter().map(|name| format!("'{name}'")).collect::<Vec<_>>().join(", ");
        out.push(build_diagnostic_conditional(
            "F3058",
            &format!("One of [{names}] is a required property"),
            m,
            rid,
            base_path,
            None,
            assignment_condition_map(&witness),
        ));
    }

    if required_xor.is_empty() {
        return;
    }
    let names = required_xor.iter().map(|name| format!("'{name}'")).collect::<Vec<_>>().join(", ");
    if let Some(witness) = all_members_absent_witness(m, rid, actual_keys, required_xor, base_path) {
        out.push(build_diagnostic_conditional(
            "F3014",
            &format!("Exactly one of [{names}] must be specified"),
            m,
            rid,
            base_path,
            None,
            assignment_condition_map(&witness),
        ));
    }
    if let Some(witness) = multiple_members_present_witness(m, rid, actual_keys, required_xor, base_path) {
        out.push(build_diagnostic_conditional(
            "F3014",
            &format!("Exactly one of [{names}] must be specified"),
            m,
            rid,
            base_path,
            None,
            assignment_condition_map(&witness),
        ));
    }
}

/// Collect the distinct condition assignments under which a `requiredOr` or
/// `requiredXor` group must be evaluated. Delegates to the generic
/// `property_scenario_assignments` helper with the group member paths.
fn required_group_scenario_assignments(
    m: &Arc<SemanticModel>,
    rid: &str,
    members: &[&str],
    base_path: &str,
) -> Option<Vec<HashMap<String, bool>>> {
    let paths: Vec<String> = members.iter().map(|name| format!("{}.{}", base_path, name)).collect();
    let refs: Vec<&str> = paths.iter().map(String::as_str).collect();
    property_scenario_assignments(m, rid, &refs)
}

const MAX_GROUP_PROPERTY_SCENARIOS: usize = MAX_GROUP_SCENARIO_ASSIGNMENTS + 1;
const MAX_GROUP_WITNESS_MERGE_ATTEMPTS: usize = MAX_GROUP_SCENARIO_MERGE_ATTEMPTS;

/// When all projections bind the same variables, their values form a lookup
/// key. A compatible join then keeps the complete assignment unchanged.
/// Mixed variable sets can require combining overlapping partial assignments,
/// even when both inputs are identical.
fn merge_projected_assignments(
    complete: &[HashMap<String, bool>],
    projected: &[HashMap<String, bool>],
) -> Option<Vec<HashMap<String, bool>>> {
    let variables: Vec<_> = projected.first()?.keys().collect();
    let projection_key = |assignment: &HashMap<String, bool>| {
        variables.iter().map(|variable| assignment.get(*variable).copied()).collect::<Option<Vec<_>>>()
    };

    let mut projection_keys = HashSet::with_capacity(projected.len());
    for projection in projected {
        if projection.len() != variables.len() {
            return None;
        }
        projection_keys.insert(projection_key(projection)?);
    }

    let mut matching_assignments = Vec::new();
    for assignment in complete {
        if projection_keys.contains(&projection_key(assignment)?) {
            matching_assignments.push(assignment.clone());
        }
    }
    Some(matching_assignments)
}

fn merge_scenario_assignments(
    model: &Arc<SemanticModel>,
    current: &[HashMap<String, bool>],
    alternatives: &[HashMap<String, bool>],
) -> Option<Vec<HashMap<String, bool>>> {
    let merged = intersect_scenario_assignments(model, current, alternatives)?;
    Some(if merged.is_empty() { current.to_vec() } else { merged })
}

fn intersect_scenario_assignments(
    model: &Arc<SemanticModel>,
    current: &[HashMap<String, bool>],
    alternatives: &[HashMap<String, bool>],
) -> Option<Vec<HashMap<String, bool>>> {
    if alternatives.is_empty() {
        return Some(Vec::new());
    }
    if let Some(merged) = merge_projected_assignments(current, alternatives)
        .or_else(|| merge_projected_assignments(alternatives, current))
    {
        return Some(merged);
    }
    let mut merged_assignments = Vec::new();
    let mut seen_assignments = HashSet::new();
    let mut merge_attempts = 0;
    for existing in current {
        for alternative in alternatives {
            merge_attempts += 1;
            if merge_attempts > MAX_GROUP_SCENARIO_MERGE_ATTEMPTS {
                model.record_budget_exhaustion(BudgetKind::SchemaScenarioMergeAttempts);
                return None;
            }
            let Some(merged) = try_merge_assignments(existing, alternative) else {
                continue;
            };
            if !is_satisfiable(model, &merged) || !scenario_consistent_with_filter(model, &merged) {
                continue;
            }
            if seen_assignments.insert(canonical_assignment(&merged)) {
                if merged_assignments.len() == MAX_GROUP_SCENARIO_ASSIGNMENTS {
                    model.record_budget_exhaustion(BudgetKind::SchemaScenarioAssignments);
                    return None;
                }
                merged_assignments.push(merged);
            }
        }
    }
    Some(merged_assignments)
}

/// Computes the distinct satisfiable condition assignments under which a group
/// of property paths must be evaluated.
///
/// The active scenario filter seeds the expansion. Each property contributes
/// its distinct satisfiable condition alternatives, which are conflict-checked
/// and combined with prior assignments. Dynamic values still contribute because
/// their presence is known even when their contents are not. Missing properties
/// add no alternatives. Returns `None` when exact enumeration exceeds the
/// bounded work budget; callers then omit the group finding rather than infer a
/// schema violation from an incomplete set of condition worlds.
fn property_scenario_assignments(
    m: &Arc<SemanticModel>,
    rid: &str,
    property_paths: &[&str],
) -> Option<Vec<HashMap<String, bool>>> {
    let Some(seed) = active_scenario_filter(m, rid) else {
        return Some(Vec::new());
    };
    let mut assignments: Vec<HashMap<String, bool>> = vec![seed.clone()];

    for property_path in property_paths {
        let (scenarios, was_curtailed) =
            m.resolve_scenarios_with_limit_shared(rid, property_path, MAX_GROUP_PROPERTY_SCENARIOS);
        if was_curtailed {
            if !m.scenario_budget_exhausted() {
                m.record_budget_exhaustion(BudgetKind::SchemaScenarioAssignments);
            }
            return None;
        }
        if scenarios.is_empty() {
            continue;
        }

        let mut property_assignments = Vec::new();
        let mut seen_property_assignments = HashSet::new();
        for (_, conditions) in scenarios.iter() {
            if !is_satisfiable(m, conditions) || !scenario_consistent_with_filter(m, conditions) {
                continue;
            }
            if seen_property_assignments.insert(canonical_assignment(conditions)) {
                if property_assignments.len() == MAX_GROUP_SCENARIO_ASSIGNMENTS {
                    m.record_budget_exhaustion(BudgetKind::SchemaScenarioAssignments);
                    return None;
                }
                property_assignments.push(conditions.clone());
            }
        }

        if property_assignments.is_empty() {
            continue;
        }

        assignments = merge_scenario_assignments(m, &assignments, &property_assignments)?;
    }

    Some(if assignments.is_empty() { vec![seed] } else { assignments })
}

fn outer_property_scenario_assignments(
    model: &Arc<SemanticModel>,
    resource_id: &str,
    property_paths: &[&str],
) -> Option<Vec<HashMap<String, bool>>> {
    let Some(seed) = active_scenario_filter(model, resource_id) else {
        return Some(Vec::new());
    };
    let mut assignments = vec![seed.clone()];
    for property_path in property_paths {
        let mut property_assignments = Vec::new();
        let mut seen_property_assignments = HashSet::new();
        for (_, conditions) in outer_resolved_scenarios(model, resource_id, property_path) {
            if !is_satisfiable(model, &conditions) || !scenario_consistent_with_filter(model, &conditions) {
                continue;
            }
            if seen_property_assignments.insert(canonical_assignment(&conditions)) {
                if property_assignments.len() == MAX_GROUP_SCENARIO_ASSIGNMENTS {
                    model.record_budget_exhaustion(BudgetKind::SchemaScenarioAssignments);
                    return None;
                }
                property_assignments.push(conditions);
            }
        }
        assignments = merge_scenario_assignments(model, &assignments, &property_assignments)?;
    }
    Some(if assignments.is_empty() { vec![seed] } else { assignments })
}

fn canonical_assignment(assignment: &HashMap<String, bool>) -> Vec<(String, bool)> {
    let mut canonical: Vec<(String, bool)> = assignment.iter().map(|(name, value)| (name.clone(), *value)).collect();
    canonical.sort_unstable();
    canonical
}

/// Attempt to merge two condition assignments. Returns `None` if they
/// contradict (same condition name, different boolean value).
fn try_merge_assignments(a: &HashMap<String, bool>, b: &HashMap<String, bool>) -> Option<HashMap<String, bool>> {
    let mut merged = a.clone();
    for (name, val) in b {
        if let Some(existing) = merged.get(name) {
            if existing != val {
                return None; // Contradiction
            }
        } else {
            merged.insert(name.clone(), *val);
        }
    }
    Some(merged)
}

/// Whether a property resolves to a non-null value in at least one satisfiable
/// scenario that is consistent with `assignment`. Dynamic values count as
/// present because their contents are unknown but the authored property survives;
/// only a concrete null represents `AWS::NoValue` absence.
///
/// When called from within `validate_sub_under_assignment`, the active
/// `SCENARIO_FILTER` is also respected - a scenario must be consistent with
/// both the group assignment and the outer branch filter.
///
/// When resolution yields no scenarios (the value is opaque), the property is
/// conservatively considered present.
fn property_present_under(
    m: &Arc<SemanticModel>,
    rid: &str,
    base: &str,
    prop: &str,
    assignment: &HashMap<String, bool>,
) -> bool {
    // Presence depends only on whether the property value itself resolves to
    // `AWS::NoValue`, so only the conditions wrapping the whole value are split;
    // conditions nested inside a present list or object cannot change the answer.
    let scenarios = outer_resolved_scenarios(m, rid, &format!("{}.{}", base, prop));
    if scenarios.is_empty() {
        return true;
    }
    scenarios.iter().any(|(val, conds)| {
        if !is_satisfiable(m, conds) {
            return false;
        }
        // Check consistency with the active SCENARIO_FILTER (outer oneOf/anyOf
        // assignment from validate_sub_under_assignment).
        if !scenario_consistent_with_filter(m, conds) {
            return false;
        }
        // Check no contradicting keys between scenario conditions and group assignment.
        for (name, value) in assignment {
            if let Some(scenario_value) = conds.get(name)
                && scenario_value != value
            {
                return false;
            }
        }
        // Verify the merged set is satisfiable.
        if !assignment.is_empty() {
            let mut merged = conds.clone();
            for (name, value) in assignment {
                merged.insert(name.clone(), *value);
            }
            if !is_satisfiable(m, &merged) {
                return false;
            }
        }
        !matches!(val, ResolvedValue::Concrete { value } if value.is_null())
    })
}

fn assign_diagnostic_rule(diagnostic: &mut Diagnostic, rule_id: &str) {
    let Some(definition) = lookup_rule(rule_id) else {
        return;
    };
    rule_id.clone_into(&mut diagnostic.rule_id);
    diagnostic.severity = definition.severity();
    diagnostic.category = Some(definition.category.as_str().to_string());
    diagnostic.rule_description = Some(definition.description.to_string());
    diagnostic.source = definition.origin;
}

fn remap_schema_diagnostic(diagnostic: &mut Diagnostic, rule: &DiagnosticRule) {
    if diagnostic.source == RuleOrigin::Schema || diagnostic.rule_id == "W3030" {
        assign_diagnostic_rule(diagnostic, &rule.rule_id);
    }
}

fn diagnostic_relevance(diagnostic: &Diagnostic) -> (usize, &str, &str, &str) {
    let property_path = diagnostic.property_path.as_deref().unwrap_or_default();
    let depth = if property_path.is_empty() { 0 } else { property_path.split('.').count() };
    (depth, property_path, diagnostic.rule_id.as_str(), diagnostic.message.as_str())
}

fn apply_diagnostic_rule(out: &mut Vec<Diagnostic>, first_index: usize, rule: Option<&DiagnosticRule>) {
    let Some(rule) = rule else {
        return;
    };
    if rule.all_matches {
        for diagnostic in out.iter_mut().skip(first_index) {
            remap_schema_diagnostic(diagnostic, rule);
        }
        return;
    }

    let selected = out
        .drain(first_index..)
        .filter(|diagnostic| {
            diagnostic.rule_id == rule.rule_id
                || diagnostic.rule_id == "W3030"
                || !matches!(diagnostic.rule_id.as_bytes().first().copied(), Some(b'W' | b'I'))
        })
        .min_by(|left, right| diagnostic_relevance(left).cmp(&diagnostic_relevance(right)));
    if let Some(mut diagnostic) = selected {
        assign_diagnostic_rule(&mut diagnostic, &rule.rule_id);
        out.push(diagnostic);
    }
}

/// Validate object keys, tagging any emitted diagnostics with the given
/// condition scenario. When `scenario` is `None`, diagnostics are unconditioned.
/// When `Some`, each emitted diagnostic records the condition assumptions that
/// make the scenario reachable.
#[allow(clippy::too_many_arguments)]
fn validate_object_keys_inner(
    out: &mut Vec<Diagnostic>,
    m: &Arc<SemanticModel>,
    rid: &str,
    rtype: &str,
    schema_props: &HashMap<String, PropSchema>,
    defs: &HashMap<String, PropSchema>,
    required: &[String],
    additional_properties: Option<bool>,
    pattern_props: &HashMap<String, PropSchema>,
    dep_req: &HashMap<String, Vec<String>>,
    dep_excl: &HashMap<String, Vec<String>>,
    schema_dependencies: &HashMap<String, PropSchema>,
    req_or: &[String],
    req_xor: &[String],
    all_of: &[SubSchema],
    any_of: &[SubSchema],
    one_of: &[SubSchema],
    actual_keys: &[String],
    base_path: &str,
    scenario: Option<&HashMap<String, bool>>,
) {
    // When an outer key scenario is provided, constrain nested composition to
    // the same condition world. The scope restores any prior nested assignment
    // during normal return and panic unwinding.
    let _scenario_filter_scope = match scenario {
        Some(outer_conditions) => {
            let Some(merged) = merged_scenario_filter(outer_conditions) else {
                return;
            };
            Some(ScenarioFilterScope::enter(merged))
        }
        None => None,
    };

    let before_len = out.len();
    for req in required {
        if !actual_keys.contains(req) {
            out.push(build_diagnostic(
                "F3003",
                &format!("'{}' is a required property", req),
                m,
                rid,
                base_path,
                Some(&format!("Add the required property '{}'", req)),
            ));
        } else if base_path == KEY_PROPERTIES {
            check_required_not_null(out, m, rid, base_path, req);
        }
    }

    if additional_properties == Some(false) && !is_custom_resource_type(rtype) {
        let known: HashSet<&str> = schema_props.keys().map(|s| s.as_str()).collect();

        let pattern_matchers: Vec<Option<std::sync::Arc<CompiledPattern>>> =
            pattern_props.keys().map(|p| compile_pattern(p)).collect();
        for key in actual_keys {
            if known.contains(key.as_str()) {
                continue;
            }
            let allowed_by_pattern =
                pattern_matchers.iter().any(|matcher| matcher.as_ref().is_none_or(|re| re.is_match(key)));
            if allowed_by_pattern {
                continue;
            }
            let suggestion = find_similar(key, &known);
            let msg = match suggestion {
                Some(s) => {
                    format!("Additional properties are not allowed ('{}' was unexpected. Did you mean '{}'?)", key, s)
                }
                None => format!("Additional properties are not allowed ('{}' was unexpected)", key),
            };
            out.push(build_diagnostic("F3002", &msg, m, rid, &format!("{}.{}", base_path, key), None));
        }
    }

    validate_key_dependencies(out, m, rid, actual_keys, dep_req, dep_excl, base_path);

    for (trigger, dependency_schema) in schema_dependencies {
        if !actual_keys.contains(trigger) {
            continue;
        }
        // A template can remove the trigger with AWS::NoValue and select a different
        // value for the dependent property under the same condition.
        let Some(filter) = active_scenario_filter(m, rid) else { continue };
        let present_worlds = dependency_member_worlds(m, rid, base_path, trigger, true, &filter);
        if filter.is_empty() && present_worlds.as_slice() == std::slice::from_ref(&filter) {
            validate_sub(out, m, rid, rtype, actual_keys, dependency_schema, defs, base_path, 0);
            continue;
        }
        for world in present_worlds {
            let _trigger_scope = ScenarioFilterScope::enter(world);
            let Some(assignments) =
                branch_scenario_assignments(m, rid, std::iter::once(dependency_schema), defs, actual_keys, base_path)
            else {
                continue;
            };
            for assignment in assignments {
                let first_diagnostic = out.len();
                validate_sub_under_assignment(
                    out,
                    m,
                    rid,
                    rtype,
                    actual_keys,
                    dependency_schema,
                    defs,
                    base_path,
                    &assignment,
                );
                attach_condition_world_to_diagnostics(&mut out[first_diagnostic..], m, rid, &assignment);
            }
        }
    }

    validate_required_groups(out, m, rid, actual_keys, req_or, req_xor, base_path);

    for sub in all_of {
        let first_diagnostic = out.len();
        validate_sub(out, m, rid, rtype, actual_keys, sub, defs, base_path, 0);
        apply_diagnostic_rule(out, first_diagnostic, sub.diagnostic_rule.as_deref());
    }

    // anyOf/oneOf group decisions are made per template condition scenario. A
    // property valued through `Fn::If` has a different concrete value in each
    // reachable scenario, and each scenario may legitimately satisfy a
    // different branch - deciding the group from values across mutually
    // exclusive scenarios both invents findings (each scenario matches exactly
    // one branch, yet globally two branches look satisfied) and misses them (an
    // invalid scenario is masked by a valid sibling scenario).
    let group_assignments = if any_of.is_empty() && one_of.is_empty() {
        Some(Vec::new())
    } else {
        branch_scenario_assignments(m, rid, any_of.iter().chain(one_of.iter()), defs, actual_keys, base_path)
    }
    .unwrap_or_default();

    if !any_of.is_empty() {
        for assignment in &group_assignments {
            let evaluations =
                evaluate_object_composition_branches(m, rid, rtype, actual_keys, any_of, defs, base_path, assignment);
            if evaluations.iter().all(|evaluation| evaluation.state == ConditionMatchState::ProvenFalse) {
                out.push(build_composition_diagnostic(
                    "F3017",
                    CompositionKind::AnyOf,
                    &evaluations,
                    m,
                    rid,
                    base_path,
                    Some(rtype),
                    None,
                    assignment_condition_map(assignment),
                ));
            }
        }
    }

    if !one_of.is_empty() {
        for assignment in &group_assignments {
            let evaluations =
                evaluate_object_composition_branches(m, rid, rtype, actual_keys, one_of, defs, base_path, assignment);
            if ConditionMatchState::exactly_one(evaluations.iter().map(|evaluation| evaluation.state))
                == ConditionMatchState::ProvenFalse
            {
                out.push(build_composition_diagnostic(
                    "F3018",
                    CompositionKind::OneOf,
                    &evaluations,
                    m,
                    rid,
                    base_path,
                    Some(rtype),
                    None,
                    assignment_condition_map(assignment),
                ));
            }
        }
    }

    // Tag every diagnostic this invocation produced with the caller's
    // condition scenario (if any). Callers passing `None` leave diagnostics
    // unconditioned, matching pre-existing behavior.
    if let Some(conds) = scenario {
        for diag in out.iter_mut().skip(before_len) {
            if diag.condition_scenario.is_none() {
                diag.condition_scenario = Some(conds.clone());
            }
        }
    }
}

/// Returns the present keys of one resolved object scenario.
fn resolved_object_keys(value: &ResolvedValue) -> Option<Vec<String>> {
    let mut keys: Vec<String> = match value {
        ResolvedValue::Map { entries } => {
            if entries.iter().any(|entry| entry.key == FN_TRANSFORM)
                || (entries.len() == 1 && is_intrinsic_key(&entries[0].key))
            {
                return None;
            }
            entries.iter().filter(|entry| !is_resolved_null(&entry.value)).map(|entry| entry.key.clone()).collect()
        }
        ResolvedValue::Concrete { value } if value.get(FN_TRANSFORM).is_some() || is_unresolved_intrinsic(value) => {
            return None;
        }
        ResolvedValue::Concrete { value } => value
            .as_object()?
            .iter()
            .filter(|(_, property_value)| !property_value.is_null())
            .map(|(property_name, _)| property_name.clone())
            .collect(),
        _ => return None,
    };
    keys.sort();
    Some(keys)
}

type CanonicalConditionAssignment = Vec<(String, bool)>;
type ComplementaryAssignmentPair = (CanonicalConditionAssignment, CanonicalConditionAssignment, usize);

#[cfg(test)]
fn merge_complementary_assignments(
    left: &HashMap<String, bool>,
    right: &HashMap<String, bool>,
) -> Option<HashMap<String, bool>> {
    if left.len() != right.len() || left.keys().any(|condition| !right.contains_key(condition)) {
        return None;
    }
    let mut differing_condition = None;
    for (condition, left_value) in left {
        let right_value = right.get(condition)?;
        if left_value != right_value {
            if differing_condition.is_some() {
                return None;
            }
            differing_condition = Some(condition);
        }
    }
    let differing_condition = differing_condition?;
    let mut merged = left.clone();
    merged.remove(differing_condition);
    Some(merged)
}

fn add_complementary_assignment_pairs(
    assignment: &CanonicalConditionAssignment,
    live_assignments: &BTreeSet<CanonicalConditionAssignment>,
    complementary_pairs: &mut BTreeSet<ComplementaryAssignmentPair>,
) {
    for differing_index in 0..assignment.len() {
        let mut neighbor = assignment.clone();
        neighbor[differing_index].1 = !neighbor[differing_index].1;
        if !live_assignments.contains(&neighbor) {
            continue;
        }
        let (lower, upper) =
            if assignment < &neighbor { (assignment.clone(), neighbor) } else { (neighbor, assignment.clone()) };
        complementary_pairs.insert((lower, upper, differing_index));
    }
}

fn minimize_key_scenario_assignments(assignments: &mut Vec<HashMap<String, bool>>) {
    let mut live_assignments: BTreeSet<CanonicalConditionAssignment> =
        assignments.iter().map(canonical_assignment).collect();
    let mut complementary_pairs = BTreeSet::new();
    for assignment in &live_assignments {
        add_complementary_assignment_pairs(assignment, &live_assignments, &mut complementary_pairs);
    }

    while let Some((lower, upper, differing_index)) = complementary_pairs.pop_first() {
        if !live_assignments.contains(&lower) || !live_assignments.contains(&upper) {
            continue;
        }
        live_assignments.remove(&lower);
        live_assignments.remove(&upper);

        let mut merged = lower;
        merged.remove(differing_index);
        if live_assignments.insert(merged.clone()) {
            add_complementary_assignment_pairs(&merged, &live_assignments, &mut complementary_pairs);
        }
    }

    *assignments = live_assignments.into_iter().map(|assignment| assignment.into_iter().collect()).collect();
}

/// Enumerates object key sets visible at `prop_path`, with the condition
/// assumptions that select each distinct set.
fn object_key_scenarios(
    m: &Arc<SemanticModel>,
    rid: &str,
    prop_path: &str,
) -> Vec<(Vec<String>, HashMap<String, bool>)> {
    // Conditions inside a child list or map cannot remove the child itself.
    // Expanding them here would enumerate unrelated values just to recover the same key set.
    let outer = outer_resolved_scenarios(m, rid, prop_path);
    let has_conditional_members = outer.iter().any(|(value, _)| {
        matches!(value, ResolvedValue::Map { entries } if entries.iter().any(|entry| {
            matches!(entry.value, ResolvedValue::Conditional { .. } | ResolvedValue::Enum { .. })
        }))
    });
    let expanded;
    let scenarios = if has_conditional_members {
        expanded = m.resolve_scenarios_shared(rid, prop_path);
        expanded.as_slice()
    } else {
        outer.as_slice()
    };
    let mut out = Vec::new();
    for (value, conditions) in scenarios {
        if !is_satisfiable(m, conditions) {
            continue;
        }
        if let Some(keys) = resolved_object_keys(value) {
            out.push((keys, conditions.clone()));
        }
    }
    let mut scenarios_by_keyset: BTreeMap<Vec<String>, Vec<HashMap<String, bool>>> = BTreeMap::new();
    for (keys, conditions) in out {
        scenarios_by_keyset.entry(keys).or_default().push(conditions);
    }
    let mut minimized = Vec::new();
    for (keys, mut assignments) in scenarios_by_keyset {
        minimize_key_scenario_assignments(&mut assignments);
        minimized.extend(assignments.into_iter().map(|assignment| (keys.clone(), assignment)));
    }
    minimized
}

/// Top-level properties of a resource may themselves be wrapped in an
/// `Fn::If` - e.g. `Properties: {Fn::If: [Cond, {a: 1}, {b: 2}]}`. Return one
/// entry per reachable branch: each entry lists the concrete top-level keys
/// a branch exposes plus the condition assumptions that reach it. When
/// properties are not wrapped in `Fn::If`, returns a single unconditioned
/// entry built directly from `res.properties.keys()`.
fn resource_property_key_scenarios(
    m: &Arc<SemanticModel>,
    rid: &str,
    res: &ResolvedResource,
) -> Vec<(Vec<String>, HashMap<String, bool>)> {
    let keys: Vec<&str> = res.properties.keys().map(String::as_str).collect();
    if keys.len() != 1 || keys[0] != FN_IF {
        let mut ks: Vec<String> = res.properties.keys().cloned().collect();
        ks.sort();
        return vec![(ks, HashMap::new())];
    }
    // Walk branches via the scenario resolver using the synthetic path
    // under which the parser stored the conditional.
    let path = format!("{}.{}", KEY_PROPERTIES, FN_IF);
    object_key_scenarios(m, rid, &path)
}

/// Keeps mutually exclusive whole-`Properties` key sets in separate worlds.
/// A missing path in another branch and an unresolved authored value both
/// resolve dynamically; only the authored key must remain present.
fn resource_property_key_worlds_under_assignment(
    m: &Arc<SemanticModel>,
    rid: &str,
    base_path: &str,
    key_scenarios: &[(Vec<String>, HashMap<String, bool>)],
    assignment: &HashMap<String, bool>,
) -> Vec<(Vec<String>, HashMap<String, bool>)> {
    let mut key_worlds = Vec::new();
    for (keys, key_conditions) in key_scenarios {
        let Some(world) = try_merge_assignments(key_conditions, assignment) else {
            continue;
        };
        if !is_satisfiable(m, &world) {
            continue;
        }
        let present_keys =
            keys.iter().filter(|key| property_present_under(m, rid, base_path, key, &world)).cloned().collect();
        key_worlds.push((present_keys, world));
    }
    key_worlds
}

fn validate_sub(
    out: &mut Vec<Diagnostic>,
    m: &Arc<SemanticModel>,
    rid: &str,
    rtype: &str,
    actual_keys: &[String],
    sub: &SubSchema,
    defs: &HashMap<String, PropSchema>,
    base_path: &str,
    depth: usize,
) -> ConditionMatchState {
    // A conditional branch may itself be (or reference) a schema with further
    // conditionals, so recursion is bounded the same way value matching is: a
    // crafted definition graph must never exhaust the stack.
    if depth > MAX_MATCH_DEPTH {
        m.record_budget_exhaustion(BudgetKind::SchemaMatchDepth);
        return ConditionMatchState::Unknown;
    }
    // Resolve $ref in the branch - a branch that references a definition uses
    // the definition's constraints. A dangling ref (definition not found) makes
    // the branch fail validation (never vacuously match).
    let resolved;
    let effective_sub = if sub.ref_name.is_some() {
        resolved = sub.resolve(defs);
        if sub.ref_name.is_some() && resolved.ref_name.is_some() {
            // Dangling ref: definition not found → branch fails
            out.push(build_diagnostic(
                "F3003",
                &format!(
                    "Composition branch references undefined definition '{}'",
                    sub.ref_name.as_deref().unwrap_or("")
                ),
                m,
                rid,
                base_path,
                None,
            ));
            return ConditionMatchState::ProvenFalse;
        }
        &*resolved
    } else {
        sub
    };

    if let Some(boolean_schema) = effective_sub.boolean_schema {
        if !boolean_schema {
            out.push(build_diagnostic(
                "F3017",
                "Value is rejected by a false composition branch",
                m,
                rid,
                base_path,
                None,
            ));
        }
        return if boolean_schema { ConditionMatchState::ProvenTrue } else { ConditionMatchState::ProvenFalse };
    }

    for req in &effective_sub.required {
        if !actual_keys.contains(req) {
            out.push(build_diagnostic(
                "F3003",
                &format!("'{}' is a required property", req),
                m,
                rid,
                base_path,
                Some(&format!("Add '{}'", req)),
            ));
        } else {
            check_required_not_null(out, m, rid, base_path, req);
        }
    }

    // additionalProperties on the branch
    if effective_sub.additional_properties == Some(false) {
        let known: std::collections::HashSet<&str> = effective_sub.properties.keys().map(|s| s.as_str()).collect();
        let pattern_matchers: Vec<Option<std::sync::Arc<CompiledPattern>>> =
            effective_sub.pattern_properties.keys().map(|p| compile_pattern(p)).collect();
        for key in actual_keys {
            if known.contains(key.as_str()) {
                continue;
            }
            let allowed_by_pattern =
                pattern_matchers.iter().any(|matcher| matcher.as_ref().is_none_or(|re| re.is_match(key)));
            if allowed_by_pattern {
                continue;
            }
            out.push(build_diagnostic(
                "F3002",
                &format!("Additional properties are not allowed ('{}' was unexpected)", key),
                m,
                rid,
                &format!("{}.{}", base_path, key),
                None,
            ));
        }
    }

    validate_key_dependencies(
        out,
        m,
        rid,
        actual_keys,
        &effective_sub.dependent_required,
        &effective_sub.dependent_excluded,
        base_path,
    );

    validate_required_groups(
        out,
        m,
        rid,
        actual_keys,
        &effective_sub.required_or,
        &effective_sub.required_xor,
        base_path,
    );

    // Value-level matching: check each property constraint in the branch against
    // the concrete resolved values at base_path. This allows anyOf/oneOf branches
    // to discriminate by type, enum, const, numeric bounds, pattern, etc.
    let value_state = validate_sub_value_constraints(
        out,
        m,
        rid,
        actual_keys,
        effective_sub,
        defs,
        base_path,
        sub.diagnostic_rule.as_deref().is_some_and(|rule| rule.all_matches),
    );

    if !effective_sub.if_then_else.is_empty() {
        let mut conditional_key_scenarios = object_key_scenarios(m, rid, base_path);
        if conditional_key_scenarios.is_empty() {
            conditional_key_scenarios.push((actual_keys.to_vec(), HashMap::new()));
        }
        validate_conditional_branches(
            out,
            m,
            rid,
            rtype,
            &effective_sub.if_then_else,
            defs,
            base_path,
            &conditional_key_scenarios,
            depth + 1,
        );
    }
    value_state
}

/// Maximum depth for recursive `schema_value_matches` calls through nested
/// composition (allOf/anyOf/oneOf) and items. Prevents unbounded recursion
/// from cyclic or deeply nested schemas.
/// Returns `true` when `value` satisfies all representable constraints in
/// `schema`. Designed for branch matching: when no satisfiable scenario
/// produces a matching value, the branch is non-matching.
///
/// Conservative: returns `true` (match) when a constraint cannot be evaluated
/// (e.g. a pattern that won't compile, an unknown format, a dynamic/opaque
/// value). The caller must never invent a mismatch from uncertainty.
fn schema_value_matches(
    value: &serde_json::Value,
    schema: &PropSchema,
    defs: &HashMap<String, PropSchema>,
    depth: usize,
) -> bool {
    schema_value_failure_reasons(value, schema, defs, depth, "").is_empty()
}

fn schema_value_match_state(
    value: &serde_json::Value,
    schema: &PropSchema,
    definitions: &HashMap<String, PropSchema>,
    depth: usize,
) -> ConditionMatchState {
    evaluate_schema_value(value, schema, definitions, depth, "").state
}

/// Keeps proof and explanation together so each nested schema is evaluated once.
struct SchemaValueEvaluation {
    state: ConditionMatchState,
    reasons: Vec<CompositionFailureReason>,
}

impl SchemaValueEvaluation {
    fn require(&mut self, child: Self) {
        if child.state == ConditionMatchState::Unknown {
            self.state = ConditionMatchState::Unknown;
        }
        self.reasons.extend(child.reasons);
    }
}

fn evaluate_value_composition_branches(
    value: &serde_json::Value,
    branches: &[SubSchema],
    defs: &HashMap<String, PropSchema>,
    property_path: &str,
) -> Vec<CompositionBranchEvaluation> {
    branches
        .iter()
        .enumerate()
        .map(|(index, branch)| {
            let evaluation = evaluate_schema_value(value, branch, defs, 0, property_path);
            CompositionBranchEvaluation::new(
                index + 1,
                evaluation.state,
                required_property_combinations(branch, defs, None),
                evaluation.reasons,
            )
        })
        .collect()
}

fn coercible_allowed_type(value: &serde_json::Value, property_type: &PropType) -> Option<(String, String)> {
    property_type.names().find_map(|expected_type| match coerce_value(value, expected_type) {
        CoerceResult::Coerced(_, description) => Some((expected_type.to_string(), description)),
        _ => None,
    })
}

fn schema_value_failure_reasons(
    value: &serde_json::Value,
    schema: &PropSchema,
    defs: &HashMap<String, PropSchema>,
    depth: usize,
    property_path: &str,
) -> Vec<CompositionFailureReason> {
    evaluate_schema_value(value, schema, defs, depth, property_path).reasons
}

#[cfg(test)]
thread_local! {
    static SCHEMA_VALUE_VISITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn evaluate_schema_value(
    value: &serde_json::Value,
    schema: &PropSchema,
    defs: &HashMap<String, PropSchema>,
    depth: usize,
    property_path: &str,
) -> SchemaValueEvaluation {
    #[cfg(test)]
    SCHEMA_VALUE_VISITS.with(|visits| visits.set(visits.get() + 1));

    let mut evaluation = SchemaValueEvaluation { state: ConditionMatchState::ProvenTrue, reasons: Vec::new() };
    if depth > MAX_MATCH_DEPTH {
        record_schema_budget_exhaustion(BudgetKind::SchemaMatchDepth);
        evaluation.state = ConditionMatchState::Unknown;
        return evaluation;
    }
    if value.is_null() {
        return evaluation;
    }

    let resolved;
    let effective = if schema.ref_name.is_some() {
        resolved = schema.resolve(defs);
        if resolved.ref_name.is_some() {
            evaluation.state = ConditionMatchState::Unknown;
            evaluation.reasons.push(CompositionFailureReason::new(
                format!(
                    "Composition branch references undefined definition '{}'",
                    schema.ref_name.as_deref().unwrap_or("")
                ),
                property_path,
            ));
            return evaluation;
        }
        &*resolved
    } else {
        schema
    };

    if let Some(boolean_schema) = effective.boolean_schema {
        if !boolean_schema {
            evaluation.state = ConditionMatchState::ProvenFalse;
            evaluation
                .reasons
                .push(CompositionFailureReason::new("Value is rejected by a false schema", property_path));
        }
        return evaluation;
    }
    if is_unresolved_intrinsic(value) || is_unresolved_value_marker(value) {
        if effective.constrains_value() {
            evaluation.state = ConditionMatchState::Unknown;
        }
        return evaluation;
    }
    if let Some(ref expected_type) = effective.prop_type
        && !type_matches(value, expected_type)
        && coercible_allowed_type(value, expected_type).is_none()
    {
        evaluation.state = ConditionMatchState::ProvenFalse;
        evaluation.reasons.push(CompositionFailureReason::new(
            format!(
                "{} has type '{}', expected type '{}'",
                format_value(value),
                json_value_type(value),
                expected_type.names().collect::<Vec<_>>().join("|")
            ),
            property_path,
        ));
        return evaluation;
    }

    let comparison_is_unknown =
        (value.is_array() || value.is_object()) && compares_composite_value(effective) && json_contains_markers(value);
    if comparison_is_unknown {
        evaluation.state = ConditionMatchState::Unknown;
    }
    if !comparison_is_unknown && !effective.enum_values.is_empty() && !enum_matches(value, &effective.enum_values) {
        evaluation.reasons.push(CompositionFailureReason::new(
            format!("{} is not one of {}", format_value(value), format_allowed_values(&effective.enum_values)),
            property_path,
        ));
    }
    if !comparison_is_unknown
        && !effective.enum_case_insensitive.is_empty()
        && !enum_matches_case_insensitive(value, &effective.enum_case_insensitive)
    {
        evaluation.reasons.push(CompositionFailureReason::new(
            format!(
                "{} is not one of {} (case-insensitive)",
                format_value(value),
                format_allowed_values(&effective.enum_case_insensitive)
            ),
            property_path,
        ));
    }
    if !comparison_is_unknown && !effective.not_enum.is_empty() && enum_matches(value, &effective.not_enum) {
        evaluation.reasons.push(CompositionFailureReason::new(
            format!("{} must not be one of {}", format_value(value), format_allowed_values(&effective.not_enum)),
            property_path,
        ));
    }
    if let Some(negated_schema) = &effective.not_schema {
        match schema_value_match_state(value, negated_schema, defs, depth + 1) {
            ConditionMatchState::ProvenTrue => evaluation
                .reasons
                .push(CompositionFailureReason::new("Value must not satisfy the negated schema", property_path)),
            ConditionMatchState::Unknown => evaluation.state = ConditionMatchState::Unknown,
            ConditionMatchState::ProvenFalse => {}
        }
    }
    if let Some(ref expected) = effective.const_value
        && !comparison_is_unknown
        && !scalar_eq(value, expected)
    {
        evaluation.reasons.push(CompositionFailureReason::new(
            format!("{} must equal {}", format_value(value), format_value(expected)),
            property_path,
        ));
    }
    if let Some(ref pattern) = effective.pattern
        && let Some(compiled) = compile_pattern(pattern)
        && let Some(actual) = coerce_to_string(value)
        && !compiled.is_match(&actual)
    {
        evaluation.reasons.push(CompositionFailureReason::new(
            format!("{} does not match pattern '{pattern}'", format_value(value)),
            property_path,
        ));
    }
    if let Some(ref format) = effective.format
        && let Some(actual) = coerce_to_string(value)
        && !format_value_matches(&actual, format)
    {
        evaluation.reasons.push(CompositionFailureReason::new(
            format!("{} does not match format '{format}'", format_value(value)),
            property_path,
        ));
    }

    if let Some(number) = coerce_to_number(value) {
        if let Some(maximum) = effective.maximum
            && number > maximum
        {
            evaluation
                .reasons
                .push(CompositionFailureReason::new(format!("{number} exceeds maximum {maximum}"), property_path));
        }
        if let Some(minimum) = effective.minimum
            && number < minimum
        {
            evaluation
                .reasons
                .push(CompositionFailureReason::new(format!("{number} is below minimum {minimum}"), property_path));
        }
        if let Some(maximum) = effective.exclusive_maximum
            && number >= maximum
        {
            evaluation
                .reasons
                .push(CompositionFailureReason::new(format!("{number} must be less than {maximum}"), property_path));
        }
        if let Some(minimum) = effective.exclusive_minimum
            && number <= minimum
        {
            evaluation
                .reasons
                .push(CompositionFailureReason::new(format!("{number} must be greater than {minimum}"), property_path));
        }
        if let Some(multiple) = effective.multiple_of
            && multiple > 0.0
        {
            let remainder = (number / multiple).round() * multiple - number;
            let epsilon = multiple * 1e-9;
            if remainder.abs() > epsilon && (multiple - remainder.abs()).abs() > epsilon {
                evaluation.reasons.push(CompositionFailureReason::new(
                    format!("{number} is not a multiple of {multiple}"),
                    property_path,
                ));
            }
        }
    }

    if (effective.min_length.is_some() || effective.max_length.is_some())
        && let Some(actual) = coerce_to_string(value)
    {
        let length = actual.chars().count() as u64;
        if let Some(maximum) = effective.max_length
            && length > maximum
        {
            evaluation.reasons.push(CompositionFailureReason::new(
                format!("String length {length} exceeds maximum {maximum}"),
                property_path,
            ));
        }
        if let Some(minimum) = effective.min_length
            && length < minimum
        {
            evaluation.reasons.push(CompositionFailureReason::new(
                format!("String length {length} is below minimum {minimum}"),
                property_path,
            ));
        }
    }

    if let Some(items) = value.as_array() {
        let length = items.iter().filter(|item| !item.is_null()).count() as u64;
        if let Some(maximum) = effective.max_items
            && length > maximum
        {
            evaluation.reasons.push(CompositionFailureReason::new(
                format!("Array length {length} exceeds maximum {maximum}"),
                property_path,
            ));
        }
        if let Some(minimum) = effective.min_items
            && length < minimum
        {
            evaluation.reasons.push(CompositionFailureReason::new(
                format!("Array length {length} is below minimum {minimum}"),
                property_path,
            ));
        }
        if let Some(keys) = unique_keys(effective, effective.items.as_deref(), defs)
            && duplicate_key_values(items, &keys)
        {
            evaluation.reasons.push(CompositionFailureReason::new(unique_keys_message(&keys), property_path));
        }
        if effective.unique_items == Some(true) && items.iter().any(json_contains_markers)
            || effective.member_constraints.unique_keys.as_deref().is_some_and(|keys| {
                !keys.is_empty()
                    && items.iter().any(|item| {
                        is_unresolved_value_marker(item)
                            || is_unresolved_intrinsic(item)
                            || keys.iter().any(|key| item.get(key).is_some_and(json_contains_markers))
                    })
            })
        {
            evaluation.state = ConditionMatchState::Unknown;
        }
        if effective.unique_items == Some(true) {
            let mut duplicate_found = false;
            for (index, item) in items.iter().enumerate() {
                if item.is_null() || json_contains_markers(item) {
                    continue;
                }
                if items[..index]
                    .iter()
                    .any(|previous| !previous.is_null() && !json_contains_markers(previous) && previous == item)
                {
                    duplicate_found = true;
                    break;
                }
            }
            if duplicate_found {
                evaluation.reasons.push(CompositionFailureReason::new("Array items must be unique", property_path));
            }
        }
        if let Some(contains_schema) = &effective.contains {
            match ConditionMatchState::any(
                items
                    .iter()
                    .filter(|item| !item.is_null())
                    .map(|item| schema_value_match_state(item, contains_schema, defs, depth + 1)),
            ) {
                ConditionMatchState::ProvenFalse => evaluation.reasons.push(CompositionFailureReason::new(
                    "Array does not contain an item satisfying the required schema",
                    property_path,
                )),
                ConditionMatchState::Unknown => evaluation.state = ConditionMatchState::Unknown,
                ConditionMatchState::ProvenTrue => {}
            }
        }
        if let Some(ref item_schema) = effective.items {
            for (index, item) in items.iter().enumerate() {
                let item_path = append_property_path(property_path, &index.to_string());
                evaluation.require(evaluate_schema_value(item, item_schema, defs, depth + 1, &item_path));
            }
        }
    }

    if let Some(object) = value.as_object() {
        let property_present = |property: &str| object.get(property).is_some_and(|candidate| !candidate.is_null());
        evaluation.require(evaluate_object_keys(
            object.iter().filter(|(_, value)| !value.is_null()).map(|(name, _)| name),
            effective,
            defs,
            depth,
            property_path,
        ));
        for (trigger, dependency_schema) in &effective.schema_dependencies {
            if property_present(trigger) {
                match schema_value_match_state(value, dependency_schema, defs, depth + 1) {
                    ConditionMatchState::ProvenFalse => evaluation.reasons.push(CompositionFailureReason::new(
                        format!("Object does not satisfy the schema dependency triggered by '{trigger}'"),
                        property_path,
                    )),
                    ConditionMatchState::Unknown => evaluation.state = ConditionMatchState::Unknown,
                    ConditionMatchState::ProvenTrue => {}
                }
            }
        }
        for required in &effective.required {
            if !property_present(required) {
                evaluation
                    .reasons
                    .push(CompositionFailureReason::new(format!("'{required}' is a required property"), property_path));
            }
        }
        for (trigger, dependencies) in &effective.dependent_required {
            if property_present(trigger) {
                for dependency in dependencies {
                    if !property_present(dependency) {
                        evaluation.reasons.push(CompositionFailureReason::new(
                            format!("'{dependency}' is a dependency of '{trigger}'"),
                            property_path,
                        ));
                    }
                }
            }
        }
        for (trigger, excluded) in &effective.dependent_excluded {
            if property_present(trigger) {
                for property in excluded {
                    if property_present(property) {
                        evaluation.reasons.push(CompositionFailureReason::new(
                            format!("'{property}' should not be included with '{trigger}'"),
                            append_property_path(property_path, property),
                        ));
                    }
                }
            }
        }
        if !effective.required_or.is_empty() && !effective.required_or.iter().any(|property| property_present(property))
        {
            evaluation.reasons.push(CompositionFailureReason::new(
                format!(
                    "At least one of {} is required",
                    effective.required_or.iter().map(|property| format!("'{property}'")).collect::<Vec<_>>().join(", ")
                ),
                property_path,
            ));
        }
        if !effective.required_xor.is_empty() {
            let present = effective.required_xor.iter().filter(|property| property_present(property)).count();
            if present != 1 {
                evaluation.reasons.push(CompositionFailureReason::new(
                    format!(
                        "Exactly one of {} is required, but {present} are present",
                        effective
                            .required_xor
                            .iter()
                            .map(|property| format!("'{property}'"))
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                    property_path,
                ));
            }
        }
        if effective.additional_properties == Some(false) {
            let pattern_matchers: Vec<Option<Arc<CompiledPattern>>> =
                effective.pattern_properties.keys().map(|pattern| compile_pattern(pattern)).collect();
            for (property, property_value) in object {
                if property_value.is_null() || effective.properties.contains_key(property) {
                    continue;
                }
                let allowed = pattern_matchers
                    .iter()
                    .any(|matcher| matcher.as_ref().is_none_or(|compiled| compiled.is_match(property)));
                if !allowed {
                    evaluation.reasons.push(CompositionFailureReason::new(
                        format!("Additional property '{property}' is not allowed"),
                        append_property_path(property_path, property),
                    ));
                }
            }
        }
        for (property, property_schema) in &effective.properties {
            if let Some(property_value) = object.get(property) {
                let child_path = append_property_path(property_path, property);
                evaluation.require(evaluate_schema_value(
                    property_value,
                    property_schema,
                    defs,
                    depth + 1,
                    &child_path,
                ));
            }
        }
        for (pattern, property_schema) in &effective.pattern_properties {
            let Some(compiled) = compile_pattern(pattern) else {
                continue;
            };
            for (property, property_value) in object {
                if compiled.is_match(property) {
                    let child_path = append_property_path(property_path, property);
                    evaluation.require(evaluate_schema_value(
                        property_value,
                        property_schema,
                        defs,
                        depth + 1,
                        &child_path,
                    ));
                }
            }
        }
    }

    for branch in &effective.all_of {
        evaluation.require(evaluate_schema_value(value, branch, defs, depth + 1, property_path));
    }
    for (branches, kind) in [(&effective.any_of, CompositionKind::AnyOf), (&effective.one_of, CompositionKind::OneOf)] {
        if branches.is_empty() {
            continue;
        }
        let alternatives: Vec<_> = branches
            .iter()
            .map(|branch| evaluate_schema_value(value, branch, defs, depth + 1, property_path))
            .collect();
        let states = alternatives.iter().map(|branch| branch.state);
        let state = match kind {
            CompositionKind::OneOf => ConditionMatchState::exactly_one(states),
            CompositionKind::AnyOf => ConditionMatchState::any(states),
        };
        match state {
            ConditionMatchState::ProvenTrue => {}
            ConditionMatchState::Unknown => evaluation.state = ConditionMatchState::Unknown,
            ConditionMatchState::ProvenFalse => {
                let matching: Vec<_> = alternatives
                    .iter()
                    .enumerate()
                    .filter_map(|(index, branch)| {
                        (branch.state == ConditionMatchState::ProvenTrue).then_some(index + 1)
                    })
                    .collect();
                if matching.is_empty() {
                    evaluation.reasons.extend(alternatives.into_iter().flat_map(|branch| branch.reasons));
                } else {
                    evaluation.reasons.push(CompositionFailureReason::new(
                        format!(
                            "Value matches nested oneOf branches {}; exactly one must match",
                            render_branch_numbers(&matching)
                        ),
                        property_path,
                    ));
                }
            }
        }
    }
    for conditional in effective.if_then_else.iter().filter(|conditional| conditional.enforce_full_branch) {
        let branch = match condition_schema_value_match_state(&conditional.condition, value, defs, depth + 1) {
            ConditionMatchState::ProvenTrue => &conditional.then_schema,
            ConditionMatchState::ProvenFalse => &conditional.else_schema,
            ConditionMatchState::Unknown => {
                evaluation.state = ConditionMatchState::Unknown;
                continue;
            }
        };
        if let Some(branch_schema) = branch {
            evaluation.require(evaluate_schema_value(value, branch_schema, defs, depth + 1, property_path));
        }
    }

    if !evaluation.reasons.is_empty() {
        evaluation.state = ConditionMatchState::ProvenFalse;
        evaluation.reasons = deduplicate_composition_reasons(evaluation.reasons);
    }
    evaluation
}

fn append_property_path(base: &str, segment: &str) -> String {
    if base.is_empty() { segment.to_string() } else { format!("{base}.{segment}") }
}

fn json_value_type(value: &serde_json::Value) -> &'static str {
    match value {
        serde_json::Value::Null => "null",
        serde_json::Value::Bool(_) => "boolean",
        serde_json::Value::Number(number) if number.is_i64() || number.is_u64() => "integer",
        serde_json::Value::Number(_) => "number",
        serde_json::Value::String(_) => "string",
        serde_json::Value::Array(_) => "array",
        serde_json::Value::Object(_) => "object",
    }
}

/// Evaluate a `ConditionSchema` against a concrete object value for use in
/// `schema_value_matches`. Mirrors the logic of `condition_matches` but
/// operates on concrete JSON values rather than the semantic model.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ConditionMatchState {
    ProvenTrue,
    ProvenFalse,
    Unknown,
}

impl ConditionMatchState {
    fn negate(self) -> Self {
        match self {
            Self::ProvenTrue => Self::ProvenFalse,
            Self::ProvenFalse => Self::ProvenTrue,
            Self::Unknown => Self::Unknown,
        }
    }

    fn all(states: impl IntoIterator<Item = Self>) -> Self {
        let mut has_unknown = false;
        for state in states {
            match state {
                Self::ProvenFalse => return Self::ProvenFalse,
                Self::Unknown => has_unknown = true,
                Self::ProvenTrue => {}
            }
        }
        if has_unknown { Self::Unknown } else { Self::ProvenTrue }
    }

    fn any(states: impl IntoIterator<Item = Self>) -> Self {
        let mut has_unknown = false;
        for state in states {
            match state {
                Self::ProvenTrue => return Self::ProvenTrue,
                Self::Unknown => has_unknown = true,
                Self::ProvenFalse => {}
            }
        }
        if has_unknown { Self::Unknown } else { Self::ProvenFalse }
    }

    fn exactly_one(states: impl IntoIterator<Item = Self>) -> Self {
        let mut proven_true = 0;
        let mut unknown = 0;
        for state in states {
            match state {
                Self::ProvenTrue => proven_true += 1,
                Self::Unknown => unknown += 1,
                Self::ProvenFalse => {}
            }
        }
        if proven_true > 1 || (proven_true == 0 && unknown == 0) {
            Self::ProvenFalse
        } else if unknown > 0 {
            Self::Unknown
        } else {
            Self::ProvenTrue
        }
    }

    fn alternatives(states: impl IntoIterator<Item = Self>) -> Self {
        let mut saw_true = false;
        let mut saw_false = false;
        for state in states {
            match state {
                Self::ProvenTrue => saw_true = true,
                Self::ProvenFalse => saw_false = true,
                Self::Unknown => return Self::Unknown,
            }
            if saw_true && saw_false {
                return Self::Unknown;
            }
        }
        if saw_true {
            Self::ProvenTrue
        } else if saw_false {
            Self::ProvenFalse
        } else {
            Self::Unknown
        }
    }
}

fn condition_property_requires_concrete_value(schema: &PropSchema) -> bool {
    let PropSchema {
        diagnostic_rule: _,
        boolean_schema,
        ref_name: _,
        prop_type,
        enum_values,
        enum_case_insensitive,
        not_enum,
        not_schema,
        contains,
        member_constraints,
        const_value,
        pattern,
        minimum,
        maximum,
        exclusive_minimum,
        exclusive_maximum,
        multiple_of,
        min_length,
        max_length,
        min_items,
        max_items,
        unique_items,
        min_properties,
        max_properties,
        format,
        properties,
        required: _,
        required_present: _,
        all_of_present: _,
        direct_condition_present: _,
        additional_properties,
        pattern_properties,
        items,
        all_of,
        any_of,
        one_of,
        if_then_else,
        dependent_required,
        dependent_excluded,
        schema_dependencies,
        required_or,
        required_xor,
    } = schema;
    let object_type_only = prop_type.as_ref().is_some_and(|property_type| {
        let names: Vec<&str> = property_type.names().collect();
        names == ["object"]
    });
    let constrained_children = properties.values().any(PropSchema::constrains_value);
    boolean_schema == &Some(false)
        || prop_type.is_some() && !object_type_only
        || !enum_values.is_empty()
        || !enum_case_insensitive.is_empty()
        || !not_enum.is_empty()
        || not_schema.is_some()
        || contains.is_some()
        || member_constraints.property_names.is_some()
        || const_value.is_some()
        || pattern.is_some()
        || minimum.is_some()
        || maximum.is_some()
        || exclusive_minimum.is_some()
        || exclusive_maximum.is_some()
        || multiple_of.is_some()
        || min_length.is_some()
        || max_length.is_some()
        || min_items.is_some()
        || max_items.is_some()
        || unique_items == &Some(true)
        || member_constraints.unique_keys.as_deref().is_some_and(|keys| !keys.is_empty())
        || min_properties.is_some()
        || max_properties.is_some()
        || format.is_some()
        || constrained_children
        || additional_properties == &Some(false)
        || !pattern_properties.is_empty()
        || items.is_some()
        || !all_of.is_empty()
        || !any_of.is_empty()
        || !one_of.is_empty()
        || !if_then_else.is_empty()
        || !dependent_required.is_empty()
        || !dependent_excluded.is_empty()
        || !schema_dependencies.is_empty()
        || !required_or.is_empty()
        || !required_xor.is_empty()
}

fn condition_schema_value_match_state(
    condition: &ConditionSchema,
    value: &serde_json::Value,
    definitions: &HashMap<String, PropSchema>,
    depth: usize,
) -> ConditionMatchState {
    if depth > MAX_MATCH_DEPTH {
        record_schema_budget_exhaustion(BudgetKind::SchemaMatchDepth);
        return ConditionMatchState::Unknown;
    }

    let mut states = Vec::new();
    if let Some(constant) = condition.constant {
        states.push(if constant { ConditionMatchState::ProvenTrue } else { ConditionMatchState::ProvenFalse });
    }
    if let Some(value_schema) = &condition.value_schema {
        states.push(schema_value_match_state(value, value_schema, definitions, depth + 1));
    }
    states.push(ConditionMatchState::all(
        condition.all_of.iter().map(|nested| condition_schema_value_match_state(nested, value, definitions, depth + 1)),
    ));
    if !condition.any_of.is_empty() {
        states.push(ConditionMatchState::any(
            condition
                .any_of
                .iter()
                .map(|nested| condition_schema_value_match_state(nested, value, definitions, depth + 1)),
        ));
    }
    if !condition.one_of.is_empty() {
        states.push(ConditionMatchState::exactly_one(
            condition
                .one_of
                .iter()
                .map(|nested| condition_schema_value_match_state(nested, value, definitions, depth + 1)),
        ));
    }
    if let Some(negated) = &condition.not {
        states.push(condition_schema_value_match_state(negated, value, definitions, depth + 1).negate());
    }

    let composition_state = ConditionMatchState::all(states);
    if composition_state == ConditionMatchState::ProvenFalse {
        return ConditionMatchState::ProvenFalse;
    }
    let mut has_unknown = composition_state == ConditionMatchState::Unknown;

    if let Some(required_type) = &condition.prop_type
        && !type_matches(value, required_type)
    {
        return ConditionMatchState::ProvenFalse;
    }

    let Some(object) = value.as_object() else {
        if json_contains_markers(value) {
            return ConditionMatchState::Unknown;
        }
        return if has_unknown { ConditionMatchState::Unknown } else { ConditionMatchState::ProvenTrue };
    };
    let object_keys: Vec<&str> = object
        .iter()
        .filter(|(_, property_value)| !property_value.is_null())
        .map(|(property_name, _)| property_name.as_str())
        .collect();
    if condition.required.iter().any(|required| !object_keys.contains(&required.as_str()))
        || condition.absent.iter().any(|absent| object_keys.contains(&absent.as_str()))
    {
        return ConditionMatchState::ProvenFalse;
    }

    for (property_name, property_schema) in &condition.properties {
        if !object_keys.contains(&property_name.as_str()) {
            continue;
        }
        let Some(property_value) = object.get(property_name) else {
            continue;
        };
        match schema_value_match_state(property_value, property_schema, definitions, depth + 1) {
            ConditionMatchState::ProvenTrue => {}
            ConditionMatchState::ProvenFalse => return ConditionMatchState::ProvenFalse,
            ConditionMatchState::Unknown => has_unknown = true,
        }
    }

    if has_unknown { ConditionMatchState::Unknown } else { ConditionMatchState::ProvenTrue }
}

/// Check value-level constraints in a composition branch against the concrete
/// resolved values at `base_path`. This produces a synthetic diagnostic into
/// `out` when no satisfiable scenario matches the branch's property value
/// constraints - making the branch non-matching for anyOf/oneOf evaluation.
///
/// Called after structural checks (required/additional/dependencies) so that
/// structural failures are not duplicated: if structural checks already failed,
/// this function still runs to add value mismatches but only emits them if the
/// branch has property-level constraints that go beyond structure.
#[allow(clippy::too_many_arguments)]
fn validate_sub_property_constraint(
    out: &mut Vec<Diagnostic>,
    model: &Arc<SemanticModel>,
    resource_id: &str,
    property_name: &str,
    property_path: &str,
    property_schema: &PropSchema,
    definitions: &HashMap<String, PropSchema>,
    all_matches: bool,
) -> ConditionMatchState {
    let resolved = property_schema.resolve(definitions);
    if !resolved.constrains_value() {
        return ConditionMatchState::ProvenTrue;
    }
    let shared_scenarios = schema_value_scenarios_json_shared(model, resource_id, property_path);
    let scenarios: Vec<_> =
        shared_scenarios.iter().filter(|(_, conditions)| scenario_consistent_with_filter(model, conditions)).collect();
    if scenarios.is_empty() {
        return ConditionMatchState::Unknown;
    }

    let has_active_scenario_filter = SCENARIO_FILTER.with(|filter| filter.borrow().is_some());
    if !has_active_scenario_filter {
        let mut states = Vec::new();
        for (value, conditions) in &scenarios {
            if !is_satisfiable(model, conditions) {
                continue;
            }
            if value.is_null() {
                states.push(ConditionMatchState::ProvenTrue);
                continue;
            }
            if defer_value_constraints(model, resource_id, property_path, value, conditions) {
                states.push(ConditionMatchState::Unknown);
                continue;
            }
            let evaluation = evaluate_schema_value(value, &resolved, definitions, 0, property_path);
            states.push(evaluation.state);
            if !evaluation.reasons.is_empty() {
                report_branch_value_failure(
                    out,
                    model,
                    resource_id,
                    property_path,
                    &resolved,
                    Some(property_name),
                    all_matches,
                    value,
                    evaluation.reasons,
                    condition_map(conditions),
                );
            }
        }
        return ConditionMatchState::alternatives(states);
    }

    validate_branch_value_scenarios(
        out,
        model,
        resource_id,
        property_path,
        &resolved,
        definitions,
        Some(property_name),
        all_matches,
        &scenarios,
    )
}

#[allow(clippy::too_many_arguments)]
fn validate_branch_value_scenarios(
    out: &mut Vec<Diagnostic>,
    model: &Arc<SemanticModel>,
    resource_id: &str,
    property_path: &str,
    schema: &PropSchema,
    definitions: &HashMap<String, PropSchema>,
    property_name: Option<&str>,
    all_matches: bool,
    scenarios: &[&(serde_json::Value, HashMap<String, bool>)],
) -> ConditionMatchState {
    let mut states = Vec::new();
    let mut first_failure = None;
    for (value, conditions) in scenarios.iter().copied() {
        if !is_satisfiable(model, conditions) {
            continue;
        }
        if value.is_null() {
            states.push(ConditionMatchState::ProvenTrue);
        } else if defer_value_constraints(model, resource_id, property_path, value, conditions) {
            states.push(ConditionMatchState::Unknown);
        } else {
            let evaluation = evaluate_schema_value(value, schema, definitions, 0, property_path);
            states.push(evaluation.state);
            if evaluation.state == ConditionMatchState::ProvenFalse && first_failure.is_none() {
                first_failure = Some((value, evaluation.reasons));
            }
        }
    }
    let state = ConditionMatchState::alternatives(states);
    if state == ConditionMatchState::ProvenFalse
        && let Some((value, reasons)) = first_failure
    {
        report_branch_value_failure(
            out,
            model,
            resource_id,
            property_path,
            schema,
            property_name,
            all_matches,
            value,
            reasons,
            None,
        );
    }
    state
}

#[allow(clippy::too_many_arguments)]
fn report_branch_value_failure(
    out: &mut Vec<Diagnostic>,
    model: &Arc<SemanticModel>,
    resource_id: &str,
    property_path: &str,
    schema: &PropSchema,
    property_name: Option<&str>,
    all_matches: bool,
    value: &serde_json::Value,
    reasons: Vec<CompositionFailureReason>,
    conditions: Option<HashMap<String, bool>>,
) {
    if all_matches {
        for reason in reasons {
            out.push(build_diagnostic_conditional(
                "F3017",
                &reason.message,
                model,
                resource_id,
                &reason.property_path,
                None,
                conditions.clone(),
            ));
        }
    } else {
        let location = property_name.map_or_else(String::new, |name| format!(" at '{name}'"));
        let message = format!(
            "{}{location} does not satisfy the composition branch constraint ({}): {}",
            format_value(value),
            describe_prop_constraints(schema),
            render_composition_reasons(&reasons, property_path)
        );
        out.push(build_diagnostic_conditional("F3017", &message, model, resource_id, property_path, None, conditions));
    }
}

fn validate_sub_value_constraints(
    out: &mut Vec<Diagnostic>,
    m: &Arc<SemanticModel>,
    rid: &str,
    actual_keys: &[String],
    sub: &SubSchema,
    defs: &HashMap<String, PropSchema>,
    base_path: &str,
    all_matches: bool,
) -> ConditionMatchState {
    let has_value_constraints = sub.properties.values().any(|schema| schema.resolve(defs).constrains_value())
        || sub.pattern_properties.values().any(|schema| schema.resolve(defs).constrains_value())
        || sub_self_constrains_value(sub);
    if !has_value_constraints {
        return ConditionMatchState::ProvenTrue;
    }

    let mut states = Vec::new();
    for (property_name, property_schema) in &sub.properties {
        if !actual_keys.contains(property_name) {
            continue;
        }
        let property_path = format!("{base_path}.{property_name}");
        states.push(validate_sub_property_constraint(
            out,
            m,
            rid,
            property_name,
            &property_path,
            property_schema,
            defs,
            all_matches,
        ));
    }
    for (pattern, property_schema) in &sub.pattern_properties {
        let Some(compiled_pattern) = compile_pattern(pattern) else {
            continue;
        };
        for property_name in actual_keys.iter().filter(|name| compiled_pattern.is_match(name)) {
            let property_path = format!("{base_path}.{property_name}");
            states.push(validate_sub_property_constraint(
                out,
                m,
                rid,
                property_name,
                &property_path,
                property_schema,
                defs,
                all_matches,
            ));
        }
    }

    // Also check constraints on the branch value itself rather than on a named
    // property. Structural fields are projected out because scenario-aware key
    // validation above already enforces them.
    if sub_self_constrains_value(sub) {
        let self_schema = schema_for_self_value_constraints(sub);
        let shared_scenarios = schema_value_scenarios_json_shared(m, rid, base_path);
        let scenarios: Vec<_> =
            shared_scenarios.iter().filter(|(_, conds)| scenario_consistent_with_filter(m, conds)).collect();
        states.push(validate_branch_value_scenarios(
            out,
            m,
            rid,
            base_path,
            &self_schema,
            defs,
            None,
            all_matches,
            &scenarios,
        ));
    }
    ConditionMatchState::all(states)
}

fn collect_condition_property_names(condition: &ConditionSchema, property_names: &mut BTreeSet<String>) {
    property_names.extend(condition.properties.keys().cloned());
    property_names.extend(condition.required.iter().cloned());
    property_names.extend(condition.absent.iter().cloned());
    for nested in condition.all_of.iter().chain(&condition.any_of).chain(&condition.one_of) {
        collect_condition_property_names(nested, property_names);
    }
    if let Some(negated) = &condition.not {
        collect_condition_property_names(negated, property_names);
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_branch_scenario_property_names(
    model: &Arc<SemanticModel>,
    schema: &PropSchema,
    definitions: &HashMap<String, PropSchema>,
    actual_keys: &[String],
    property_names: &mut BTreeSet<String>,
    presence_property_names: &mut BTreeSet<String>,
    depth: usize,
) -> bool {
    if depth > MAX_MATCH_DEPTH {
        model.record_budget_exhaustion(BudgetKind::SchemaMatchDepth);
        return false;
    }
    let resolved = schema.resolve(definitions);
    property_names.extend(resolved.properties.keys().cloned());
    property_names.extend(resolved.required.iter().cloned());
    property_names.extend(resolved.required_or.iter().cloned());
    property_names.extend(resolved.required_xor.iter().cloned());
    if resolved.additional_properties == Some(false)
        || resolved.min_properties.is_some()
        || resolved.max_properties.is_some()
    {
        presence_property_names.extend(actual_keys.iter().cloned());
    }
    for pattern in resolved.pattern_properties.keys() {
        let Some(compiled_pattern) = compile_pattern(pattern) else {
            continue;
        };
        property_names.extend(actual_keys.iter().filter(|name| compiled_pattern.is_match(name)).cloned());
    }
    for (trigger, members) in &resolved.dependent_required {
        presence_property_names.insert(trigger.clone());
        presence_property_names.extend(members.iter().cloned());
    }
    for (trigger, members) in &resolved.dependent_excluded {
        presence_property_names.insert(trigger.clone());
        presence_property_names.extend(members.iter().cloned());
    }
    for (trigger, dependency) in &resolved.schema_dependencies {
        presence_property_names.insert(trigger.clone());
        if !collect_branch_scenario_property_names(
            model,
            dependency,
            definitions,
            actual_keys,
            property_names,
            presence_property_names,
            depth + 1,
        ) {
            return false;
        }
    }
    for conditional in &resolved.if_then_else {
        collect_condition_property_names(&conditional.condition, property_names);
        for branch in conditional.then_schema.iter().chain(&conditional.else_schema) {
            if !collect_branch_scenario_property_names(
                model,
                branch,
                definitions,
                actual_keys,
                property_names,
                presence_property_names,
                depth + 1,
            ) {
                return false;
            }
        }
    }
    for nested in resolved
        .not_schema
        .iter()
        .map(Box::as_ref)
        .chain(&resolved.all_of)
        .chain(&resolved.any_of)
        .chain(&resolved.one_of)
    {
        if !collect_branch_scenario_property_names(
            model,
            nested,
            definitions,
            actual_keys,
            property_names,
            presence_property_names,
            depth + 1,
        ) {
            return false;
        }
    }
    true
}

/// The distinct template-condition assignments under which an `anyOf`/`oneOf`
/// group must be decided. Pattern-property branches include only authored keys
/// that the pattern can constrain.
fn branch_scenario_assignments<'a>(
    model: &Arc<SemanticModel>,
    resource_id: &str,
    branches: impl Iterator<Item = &'a SubSchema>,
    definitions: &HashMap<String, PropSchema>,
    actual_keys: &[String],
    base_path: &str,
) -> Option<Vec<HashMap<String, bool>>> {
    let mut property_names = BTreeSet::new();
    let mut presence_property_names = BTreeSet::new();
    for branch in branches {
        if !collect_branch_scenario_property_names(
            model,
            branch,
            definitions,
            actual_keys,
            &mut property_names,
            &mut presence_property_names,
            0,
        ) {
            return None;
        }
    }

    let property_paths: Vec<String> =
        property_names.into_iter().map(|property_name| format!("{base_path}.{property_name}")).collect();
    let property_path_refs: Vec<&str> = property_paths.iter().map(String::as_str).collect();
    let value_assignments = property_scenario_assignments(model, resource_id, &property_path_refs)?;

    let presence_paths: Vec<String> =
        presence_property_names.into_iter().map(|property_name| format!("{base_path}.{property_name}")).collect();
    let presence_path_refs: Vec<&str> = presence_paths.iter().map(String::as_str).collect();
    let presence_assignments = outer_property_scenario_assignments(model, resource_id, &presence_path_refs)?;

    merge_scenario_assignments(model, &value_assignments, &presence_assignments)
}

/// The scenario tag for a group diagnostic: `None` for the unconditional
/// assignment (matching the untagged diagnostics emitted before scenario-aware
/// grouping), the assignment itself otherwise.
fn assignment_condition_map(assignment: &HashMap<String, bool>) -> Option<HashMap<String, bool>> {
    if assignment.is_empty() { None } else { Some(assignment.clone()) }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CompositionKind {
    AnyOf,
    OneOf,
}

impl CompositionKind {
    fn name(self) -> &'static str {
        match self {
            CompositionKind::AnyOf => "anyOf",
            CompositionKind::OneOf => "oneOf",
        }
    }

    fn expected_constraint(self) -> &'static str {
        match self {
            CompositionKind::AnyOf => "at least one anyOf branch",
            CompositionKind::OneOf => "exactly one oneOf branch",
        }
    }
}

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
struct CompositionFailureReason {
    message: String,
    property_path: String,
}

impl CompositionFailureReason {
    fn new(message: impl Into<String>, property_path: impl Into<String>) -> Self {
        Self { message: message.into(), property_path: property_path.into() }
    }
}

#[derive(Clone, Debug)]
struct CompositionBranchEvaluation {
    branch: usize,
    state: ConditionMatchState,
    required_property_combinations: Vec<Vec<String>>,
    required_property_combinations_curtailed: bool,
    failure_reasons: Vec<CompositionFailureReason>,
}

impl CompositionBranchEvaluation {
    fn new(
        branch: usize,
        state: ConditionMatchState,
        required_property_combinations: (Vec<Vec<String>>, bool),
        failure_reasons: Vec<CompositionFailureReason>,
    ) -> Self {
        let (mut required_property_combinations, required_property_combinations_curtailed) =
            required_property_combinations;
        for combination in &mut required_property_combinations {
            combination.sort();
            combination.dedup();
        }
        required_property_combinations.retain(|combination| !combination.is_empty());
        required_property_combinations.sort();
        required_property_combinations.dedup();
        Self {
            branch,
            state,
            required_property_combinations,
            required_property_combinations_curtailed,
            failure_reasons: deduplicate_composition_reasons(failure_reasons),
        }
    }
}

fn deduplicate_composition_reasons(mut reasons: Vec<CompositionFailureReason>) -> Vec<CompositionFailureReason> {
    reasons.sort();
    reasons.dedup();
    reasons
}

#[allow(clippy::too_many_arguments)]
fn evaluate_object_composition_branches(
    m: &Arc<SemanticModel>,
    rid: &str,
    rtype: &str,
    actual_keys: &[String],
    branches: &[SubSchema],
    defs: &HashMap<String, PropSchema>,
    base_path: &str,
    assignment: &HashMap<String, bool>,
) -> Vec<CompositionBranchEvaluation> {
    branches
        .iter()
        .enumerate()
        .map(|(index, branch)| {
            let mut branch_diagnostics = Vec::new();
            let value_state = validate_sub_under_assignment(
                &mut branch_diagnostics,
                m,
                rid,
                rtype,
                actual_keys,
                branch,
                defs,
                base_path,
                assignment,
            );
            let state = if branch_diagnostics.is_empty() { value_state } else { ConditionMatchState::ProvenFalse };
            let failure_reasons = branch_diagnostics
                .into_iter()
                .map(|diagnostic| {
                    CompositionFailureReason::new(
                        diagnostic.message,
                        diagnostic.property_path.unwrap_or_else(|| base_path.to_string()),
                    )
                })
                .collect();
            CompositionBranchEvaluation::new(
                index + 1,
                state,
                required_property_combinations(branch, defs, Some(rtype)),
                failure_reasons,
            )
        })
        .collect()
}

/// Required properties whose dedicated implementation already emits the
/// resource-specific finding. Generic branch explanations omit them so one
/// composition failure does not advertise a requirement the schema validator
/// deliberately delegates.
fn extension_required_covered_by_dedicated_rule(resource_type: &str, property_name: &str) -> bool {
    matches!(
        (resource_type, property_name),
        ("AWS::DynamoDB::Table", "ProvisionedThroughput")
            | ("AWS::S3::Bucket", "OwnershipControls")
            | ("AWS::ElasticLoadBalancingV2::Listener", "Certificates")
            | ("AWS::RDS::DBInstance", "BackupRetentionPeriod")
    )
}

/// Maximum required-property combinations retained for one composition branch's
/// diagnostic context. These combinations explain a failure; they do not decide
/// whether the branch matched. Capping them therefore bounds message/context work
/// without changing validation correctness.
fn required_property_combinations(
    branch: &SubSchema,
    defs: &HashMap<String, PropSchema>,
    rtype: Option<&str>,
) -> (Vec<Vec<String>>, bool) {
    let resolved;
    let effective = if branch.ref_name.is_some() {
        resolved = branch.resolve(defs);
        if resolved.ref_name.is_some() {
            return (Vec::new(), false);
        }
        &*resolved
    } else {
        branch
    };

    let mut base: Vec<String> = effective
        .required
        .iter()
        .filter(|property| {
            rtype.is_none_or(|resource_type| !extension_required_covered_by_dedicated_rule(resource_type, property))
        })
        .cloned()
        .collect();
    base.sort();
    base.dedup();

    if effective.required.is_empty() && effective.required_or.is_empty() && effective.required_xor.is_empty() {
        return (Vec::new(), false);
    }

    let mut combinations = vec![base];
    let mut curtailed = expand_required_choice_group(&mut combinations, &effective.required_or, false);
    curtailed |= expand_required_choice_group(&mut combinations, &effective.required_xor, true);
    (combinations, curtailed)
}

/// Expands one required-choice group, returning whether the explanation set was
/// curtailed at [`MAX_REQUIRED_PROPERTY_COMBINATIONS`].
fn expand_required_choice_group(combinations: &mut Vec<Vec<String>>, choices: &[String], exactly_one: bool) -> bool {
    if choices.is_empty() {
        return false;
    }

    let mut expanded = Vec::new();
    let mut curtailed = false;
    'combinations: for combination in combinations.iter() {
        let present = choices.iter().filter(|choice| combination.contains(choice)).count();
        if present > 0 {
            if !exactly_one || present == 1 {
                if expanded.len() == MAX_REQUIRED_PROPERTY_COMBINATIONS {
                    curtailed = true;
                    break;
                }
                expanded.push(combination.clone());
            }
            continue;
        }
        for choice in choices {
            if expanded.len() == MAX_REQUIRED_PROPERTY_COMBINATIONS {
                curtailed = true;
                break 'combinations;
            }
            let mut candidate = combination.clone();
            candidate.push(choice.clone());
            expanded.push(candidate);
        }
    }
    *combinations = expanded;
    curtailed
}

#[allow(clippy::too_many_arguments)]
fn build_composition_diagnostic(
    rule_id: &str,
    kind: CompositionKind,
    evaluations: &[CompositionBranchEvaluation],
    m: &Arc<SemanticModel>,
    rid: &str,
    property_path: &str,
    resource_type: Option<&str>,
    actual_value: Option<&serde_json::Value>,
    condition_scenario: Option<HashMap<String, bool>>,
) -> Diagnostic {
    let matching_branches: Vec<usize> = evaluations
        .iter()
        .filter(|evaluation| evaluation.state == ConditionMatchState::ProvenTrue)
        .map(|evaluation| evaluation.branch)
        .collect();
    let match_count = matching_branches.len();
    let branch_count = evaluations.len();
    let match_outcome = if match_count == 0 { "zeroMatches" } else { "multipleMatches" };

    let target = resource_type.map(|rtype| format!(" for {rtype}")).unwrap_or_default();
    let mut message = match (kind, match_count) {
        (CompositionKind::AnyOf, _) => format!(
            "Value is not valid under any of the {branch_count} anyOf schemas{target} (0 branches matched; at least one is required)."
        ),
        (CompositionKind::OneOf, 0) => format!(
            "Value is not valid under any of the {branch_count} oneOf schemas{target} (0 branches matched; exactly one is required)."
        ),
        (CompositionKind::OneOf, _) => format!(
            "Value is valid under more than one of the {branch_count} oneOf schemas{target} ({match_count} branches matched; exactly one is required). Matching branches: {}.",
            render_branch_numbers(&matching_branches)
        ),
    };

    let mut valid_combination_set = BTreeSet::new();
    let mut combinations_curtailed =
        evaluations.iter().any(|evaluation| evaluation.required_property_combinations_curtailed);
    'evaluations: for evaluation in evaluations {
        for combination in &evaluation.required_property_combinations {
            if valid_combination_set.contains(combination) {
                continue;
            }
            if valid_combination_set.len() == MAX_REQUIRED_PROPERTY_COMBINATIONS {
                combinations_curtailed = true;
                break 'evaluations;
            }
            valid_combination_set.insert(combination.clone());
        }
    }
    let valid_combinations: Vec<Vec<String>> = valid_combination_set.into_iter().collect();
    if !valid_combinations.is_empty() {
        message.push_str(" Required property combinations: ");
        message.push_str(
            &valid_combinations
                .iter()
                .map(|combination| {
                    format!(
                        "[{}]",
                        combination.iter().map(|property| format!("'{property}'")).collect::<Vec<_>>().join(", ")
                    )
                })
                .collect::<Vec<_>>()
                .join(" or "),
        );
        message.push('.');
    }
    if combinations_curtailed {
        m.record_budget_exhaustion(BudgetKind::RequiredPropertyCombinations);
        message.push_str(&format!(
            " Additional required-property combinations were omitted after the deterministic limit of {MAX_REQUIRED_PROPERTY_COMBINATIONS}."
        ));
    }

    if match_count == 0 {
        let failure_summaries: Vec<String> = evaluations
            .iter()
            .filter(|evaluation| evaluation.state != ConditionMatchState::ProvenTrue)
            .map(|evaluation| {
                let reasons = render_composition_reasons(&evaluation.failure_reasons, property_path);
                format!("branch {}: {reasons}", evaluation.branch)
            })
            .collect();
        if !failure_summaries.is_empty() {
            message.push_str(" Branch failures: ");
            message.push_str(&failure_summaries.join("; "));
            message.push('.');
        }
    }

    let mut extra = HashMap::new();
    extra.insert("compositionKind".to_string(), serde_json::json!(kind.name()).into());
    extra.insert("matchOutcome".to_string(), serde_json::json!(match_outcome).into());
    extra.insert("branchCount".to_string(), serde_json::json!(branch_count).into());
    extra.insert("matchCount".to_string(), serde_json::json!(match_count).into());
    if !valid_combinations.is_empty() {
        extra.insert("validPropertyCombinations".to_string(), serde_json::json!(valid_combinations).into());
    }
    if combinations_curtailed {
        extra.insert("validPropertyCombinationsCurtailed".to_string(), serde_json::json!(true).into());
        extra.insert(
            "validPropertyCombinationsLimit".to_string(),
            serde_json::json!(MAX_REQUIRED_PROPERTY_COMBINATIONS).into(),
        );
    }
    if !matching_branches.is_empty() {
        extra.insert("matchingBranches".to_string(), serde_json::json!(matching_branches).into());
    }
    let branch_failures: Vec<serde_json::Value> = evaluations
        .iter()
        .filter(|evaluation| evaluation.state != ConditionMatchState::ProvenTrue)
        .map(|evaluation| {
            let reasons: Vec<serde_json::Value> = evaluation
                .failure_reasons
                .iter()
                .map(|reason| {
                    serde_json::json!({
                        "message": reason.message,
                        "propertyPath": reason.property_path,
                    })
                })
                .collect();
            serde_json::json!({
                "branch": evaluation.branch,
                "reasons": reasons,
            })
        })
        .collect();
    if !branch_failures.is_empty() {
        extra.insert("branchFailures".to_string(), serde_json::json!(branch_failures).into());
    }

    let mut diagnostic =
        build_diagnostic_conditional(rule_id, &message, m, rid, property_path, None, condition_scenario);
    diagnostic.context = Some(ViolationContext {
        actual_value: actual_value.cloned().map(Into::into),
        expected_constraint: Some(kind.expected_constraint().to_string()),
        property: None,
        lifecycle: None,
        resolution_source: None,
        extra: Some(extra),
    });
    diagnostic
}

fn render_branch_numbers(branches: &[usize]) -> String {
    branches.iter().map(usize::to_string).collect::<Vec<_>>().join(", ")
}

fn render_composition_reasons(reasons: &[CompositionFailureReason], default_path: &str) -> String {
    reasons
        .iter()
        .map(|reason| {
            if reason.property_path.is_empty() || reason.property_path == default_path {
                reason.message.clone()
            } else {
                format!("at '{}': {}", reason.property_path, reason.message)
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// Runs `validate_sub` restricted to one condition assignment: only value
/// scenarios consistent with `assignment` participate in branch matching, so a
/// value from a mutually exclusive `Fn::If` branch cannot decide this one.
///
/// Preserves and restores any previously active SCENARIO_FILTER so that nested
/// composition (e.g. requiredXor inside a oneOf branch inside an outer oneOf)
/// retains the outer constraint rather than clearing it.
#[allow(clippy::too_many_arguments)]
fn validate_sub_under_assignment(
    out: &mut Vec<Diagnostic>,
    m: &Arc<SemanticModel>,
    rid: &str,
    rtype: &str,
    actual_keys: &[String],
    sub: &SubSchema,
    defs: &HashMap<String, PropSchema>,
    base_path: &str,
    assignment: &HashMap<String, bool>,
) -> ConditionMatchState {
    let Some(merged) = merged_scenario_filter(assignment) else {
        return ConditionMatchState::Unknown;
    };
    let _scenario_filter_scope = ScenarioFilterScope::enter(merged.clone());
    let effective_keys: Vec<String> =
        actual_keys.iter().filter(|key| property_present_under(m, rid, base_path, key, &merged)).cloned().collect();
    validate_sub(out, m, rid, rtype, &effective_keys, sub, defs, base_path, 0)
}

struct ScenarioFilterScope {
    previous: Option<HashMap<String, bool>>,
}

impl ScenarioFilterScope {
    fn enter(assignment: HashMap<String, bool>) -> Self {
        let previous = SCENARIO_FILTER.with(|filter| filter.replace(Some(assignment)));
        Self { previous }
    }
}

impl Drop for ScenarioFilterScope {
    fn drop(&mut self) {
        let previous = self.previous.take();
        SCENARIO_FILTER.with(|filter| {
            filter.replace(previous);
        });
    }
}

fn merged_scenario_filter(assignment: &HashMap<String, bool>) -> Option<HashMap<String, bool>> {
    SCENARIO_FILTER.with(|filter| {
        let mut merged = filter.borrow().clone().unwrap_or_default();
        for (name, value) in assignment {
            if merged.get(name).is_some_and(|previous| previous != value) {
                return None;
            }
            merged.insert(name.clone(), *value);
        }
        Some(merged)
    })
}

fn reset_scenario_filter() {
    SCENARIO_FILTER.with(|filter| {
        filter.replace(None);
    });
}

thread_local! {
    /// The condition assignment the current branch-matching pass is scoped to.
    ///
    /// Threaded as task-local state rather than a parameter because
    /// `validate_sub` recurses through conditional branches and nested
    /// composition, and the filter applies uniformly to every value lookup
    /// underneath one group decision.
    static SCENARIO_FILTER: std::cell::RefCell<Option<HashMap<String, bool>>> = const { std::cell::RefCell::new(None) };

    /// Budget kinds exhausted by schema-local functions that lack direct access
    /// to the SemanticModel. Drained into the model's budget tracker after
    /// initial schema validation and after schema context enrichment.
    static SCHEMA_BUDGET_EXHAUSTIONS: std::cell::RefCell<BTreeSet<BudgetKind>> =
        const { std::cell::RefCell::new(BTreeSet::new()) };
}

fn record_schema_budget_exhaustion(kind: BudgetKind) {
    SCHEMA_BUDGET_EXHAUSTIONS.with(|exhaustions| {
        exhaustions.borrow_mut().insert(kind);
    });
}

fn reset_schema_budget_exhaustions() {
    SCHEMA_BUDGET_EXHAUSTIONS.with(|exhaustions| exhaustions.borrow_mut().clear());
}

fn drain_schema_budget_exhaustions(model: &Arc<SemanticModel>) {
    SCHEMA_BUDGET_EXHAUSTIONS.with(|exhaustions| {
        for kind in std::mem::take(&mut *exhaustions.borrow_mut()) {
            model.record_budget_exhaustion(kind);
        }
    });
}

/// Whether a value scenario's conditions are consistent with the active
/// assignment (if any): no contradicting keys, and the union satisfiable.
fn scenario_consistent_with_filter(m: &Arc<SemanticModel>, conds: &HashMap<String, bool>) -> bool {
    SCENARIO_FILTER.with(|filter| {
        let borrowed = filter.borrow();
        let Some(assignment) = borrowed.as_ref() else {
            return true;
        };
        for (name, value) in assignment {
            if let Some(scenario_value) = conds.get(name)
                && scenario_value != value
            {
                return false;
            }
        }
        let mut merged = conds.clone();
        for (name, value) in assignment {
            merged.insert(name.clone(), *value);
        }
        is_satisfiable(m, &merged)
    })
}

/// Whether a composition branch states value constraints on the instance
/// itself (rather than on named properties). Destructured exhaustively so a
/// newly added constraint field cannot be silently skipped.
///
/// Structural fields enforced directly by `validate_sub` are excluded so the
/// value matcher does not double-report them. Pattern-property value constraints
/// are evaluated against their concrete matching keys before this self-check.
/// `ref_name` is excluded because the caller resolves the branch before the
/// self-check.
fn sub_self_constrains_value(sub: &PropSchema) -> bool {
    let PropSchema {
        diagnostic_rule: _,
        boolean_schema,
        ref_name: _,
        prop_type,
        enum_values,
        enum_case_insensitive,
        not_enum,
        not_schema,
        contains,
        member_constraints,
        const_value,
        pattern,
        minimum,
        maximum,
        exclusive_minimum,
        exclusive_maximum,
        multiple_of,
        min_length,
        max_length,
        min_items,
        max_items,
        unique_items,
        min_properties,
        max_properties,
        format,
        properties: _,
        required: _,
        required_present: _,
        all_of_present: _,
        direct_condition_present: _,
        additional_properties: _,
        pattern_properties: _,
        items,
        all_of,
        any_of,
        one_of,
        if_then_else,
        dependent_required: _,
        dependent_excluded: _,
        schema_dependencies,
        required_or: _,
        required_xor: _,
    } = sub;
    boolean_schema == &Some(false)
        || prop_type.is_some()
        || !enum_values.is_empty()
        || !enum_case_insensitive.is_empty()
        || !not_enum.is_empty()
        || not_schema.is_some()
        || contains.is_some()
        || member_constraints.property_names.is_some()
        || const_value.is_some()
        || pattern.is_some()
        || minimum.is_some()
        || maximum.is_some()
        || exclusive_minimum.is_some()
        || exclusive_maximum.is_some()
        || multiple_of.is_some()
        || min_length.is_some()
        || max_length.is_some()
        || min_items.is_some()
        || max_items.is_some()
        || unique_items == &Some(true)
        || member_constraints.unique_keys.as_deref().is_some_and(|keys| !keys.is_empty())
        || min_properties.is_some()
        || max_properties.is_some()
        || format.is_some()
        || items.is_some()
        || !all_of.is_empty()
        || !any_of.is_empty()
        || !one_of.is_empty()
        || !if_then_else.is_empty()
        || !schema_dependencies.is_empty()
}

fn schema_for_self_value_constraints(sub: &PropSchema) -> PropSchema {
    PropSchema {
        ref_name: None,
        properties: HashMap::new(),
        required: Vec::new(),
        required_present: false,
        additional_properties: None,
        pattern_properties: HashMap::new(),
        dependent_required: HashMap::new(),
        dependent_excluded: HashMap::new(),
        required_or: Vec::new(),
        required_xor: Vec::new(),
        ..sub.clone()
    }
}

/// A short, human-readable summary of the constraints a property schema states,
/// for composition-branch diagnostics. Names the checks a value would have to
/// satisfy, most specific first.
fn describe_prop_constraints(schema: &PropSchema) -> String {
    let mut parts: Vec<String> = Vec::new();
    if let Some(ref pt) = schema.prop_type {
        parts.push(format!("type '{}'", pt.names().collect::<Vec<_>>().join("|")));
    }
    if !schema.enum_values.is_empty() {
        parts.push(format!("one of {}", format_allowed_values(&schema.enum_values)));
    }
    if !schema.enum_case_insensitive.is_empty() {
        parts.push(format!("one of {} (case-insensitive)", format_allowed_values(&schema.enum_case_insensitive)));
    }
    if !schema.not_enum.is_empty() {
        parts.push(format!("none of {}", format_allowed_values(&schema.not_enum)));
    }
    if let Some(ref cv) = schema.const_value {
        parts.push(format!("exactly {cv}"));
    }
    if let Some(ref pattern) = schema.pattern {
        parts.push(format!("pattern '{pattern}'"));
    }
    if let Some(min) = schema.minimum {
        parts.push(format!("minimum {min}"));
    }
    if let Some(max) = schema.maximum {
        parts.push(format!("maximum {max}"));
    }
    if let Some(min) = schema.exclusive_minimum {
        parts.push(format!("exclusiveMinimum {min}"));
    }
    if let Some(max) = schema.exclusive_maximum {
        parts.push(format!("exclusiveMaximum {max}"));
    }
    if let Some(mult) = schema.multiple_of {
        parts.push(format!("multipleOf {mult}"));
    }
    if let Some(min) = schema.min_length {
        parts.push(format!("minLength {min}"));
    }
    if let Some(max) = schema.max_length {
        parts.push(format!("maxLength {max}"));
    }
    if let Some(min) = schema.min_items {
        parts.push(format!("minItems {min}"));
    }
    if let Some(max) = schema.max_items {
        parts.push(format!("maxItems {max}"));
    }
    if let Some(min) = schema.min_properties {
        parts.push(format!("minProperties {min}"));
    }
    if let Some(max) = schema.max_properties {
        parts.push(format!("maxProperties {max}"));
    }
    if !schema.required.is_empty() {
        parts.push(format!(
            "requires {}",
            schema.required.iter().map(|p| format!("'{p}'")).collect::<Vec<_>>().join(", ")
        ));
    }
    if schema.items.is_some() {
        parts.push("an item schema".to_string());
    }
    if !schema.properties.is_empty() {
        parts.push("nested property constraints".to_string());
    }
    if !schema.all_of.is_empty() || !schema.any_of.is_empty() || !schema.one_of.is_empty() {
        parts.push("nested composition".to_string());
    }
    if !schema.if_then_else.is_empty() {
        parts.push("a conditional constraint".to_string());
    }
    if parts.is_empty() { "the branch schema".to_string() } else { parts.join(", ") }
}

/// Only outer member conditions can change a key's presence. Values nested
/// inside a present object or list need not be expanded.
fn dependency_member_worlds(
    model: &Arc<SemanticModel>,
    resource_id: &str,
    base_path: &str,
    name: &str,
    present: bool,
    filter: &HashMap<String, bool>,
) -> Vec<HashMap<String, bool>> {
    let scenarios = outer_resolved_scenarios(model, resource_id, &append_property_path(base_path, name));
    // A dynamic value or a conditional between surviving values does not
    // change the presence of an authored key.
    if scenarios.iter().all(|(value, _)| !is_resolved_null(value)) {
        return if present { vec![filter.clone()] } else { Vec::new() };
    }
    let mut worlds: Vec<_> = scenarios
        .into_iter()
        .filter(|(value, _)| is_resolved_null(value) != present)
        .filter_map(|(_, conditions)| try_merge_assignments(filter, &conditions))
        .filter(|world| assignment_is_proven_satisfiable(model, world))
        .collect();
    if worlds.len() > 1 {
        minimize_key_scenario_assignments(&mut worlds);
    }
    worlds
}

fn validate_key_dependencies(
    out: &mut Vec<Diagnostic>,
    model: &Arc<SemanticModel>,
    resource_id: &str,
    keys: &[String],
    required: &HashMap<String, Vec<String>>,
    excluded: &HashMap<String, Vec<String>>,
    base_path: &str,
) {
    if required.is_empty() && excluded.is_empty() {
        return;
    }
    let Some(filter) = active_scenario_filter(model, resource_id) else { return };
    for (dependencies, is_exclusion) in [(required, false), (excluded, true)] {
        for (trigger, members) in dependencies {
            if !keys.contains(trigger) {
                continue;
            }
            let active = dependency_member_worlds(model, resource_id, base_path, trigger, true, &filter);
            if active.is_empty() {
                continue;
            }
            for member in members {
                let worlds = if !keys.contains(member) {
                    if is_exclusion {
                        continue;
                    }
                    active.clone()
                } else {
                    let conflicting =
                        dependency_member_worlds(model, resource_id, base_path, member, is_exclusion, &filter);
                    let Some(overlap) = intersect_scenario_assignments(model, &active, &conflicting) else { continue };
                    overlap
                };
                if worlds.is_empty() {
                    continue;
                }
                let (rule, message, path, fix) = if is_exclusion {
                    (
                        "F3020",
                        format!("'{member}' should not be included with '{trigger}'"),
                        append_property_path(base_path, member),
                        None,
                    )
                } else {
                    (
                        "F3021",
                        format!("'{member}' is a dependency of '{trigger}'"),
                        base_path.to_owned(),
                        Some(format!("Add '{member}' when '{trigger}' is specified")),
                    )
                };
                for world in worlds {
                    out.push(build_diagnostic_conditional(
                        rule,
                        &message,
                        model,
                        resource_id,
                        &path,
                        fix.as_deref(),
                        condition_map(&world),
                    ));
                }
            }
        }
    }
}

/// A conditional constraint in the bundled schemas together with the rule that
/// reports it instead of the standard schema rule.
struct ConditionalConstraintRule {
    resource_type: &'static str,
    property_name: &'static str,
    value_rule_id: &'static str,
    owned_values: &'static [(StandardConditionalConstraint, DedicatedConstraintValue)],
    required_rule_id: Option<&'static str>,
    context: Option<&'static str>,
}

const CONDITIONAL_CONSTRAINT_RULES: [ConditionalConstraintRule; 9] = [
    ConditionalConstraintRule {
        resource_type: "AWS::Batch::ComputeEnvironment",
        property_name: "ServiceRole",
        value_rule_id: "F3033",
        owned_values: &[(StandardConditionalConstraint::MinLength, DedicatedConstraintValue::MinLength(1))],
        required_rule_id: Some("F3003"),
        context: Some("for an unmanaged compute environment"),
    },
    ConditionalConstraintRule {
        resource_type: "AWS::Cognito::UserPoolDomain",
        property_name: "Domain",
        value_rule_id: "E3031",
        owned_values: &[
            (
                StandardConditionalConstraint::Pattern,
                DedicatedConstraintValue::Pattern(
                    "^[a-z0-9](?:[a-z0-9\\-]*[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9\\-]*[a-z0-9])?)+$",
                ),
            ),
            (
                StandardConditionalConstraint::Pattern,
                DedicatedConstraintValue::Pattern("^[a-z0-9](?:[a-z0-9\\-]{0,61}[a-z0-9])?$"),
            ),
        ],
        required_rule_id: None,
        context: None,
    },
    ConditionalConstraintRule {
        resource_type: "AWS::DynamoDB::GlobalTable",
        property_name: "AttributeDefinitions",
        value_rule_id: "E3032",
        owned_values: &[(StandardConditionalConstraint::MinItems, DedicatedConstraintValue::MinItems(2))],
        required_rule_id: None,
        context: Some("for a table with local secondary indexes"),
    },
    ConditionalConstraintRule {
        resource_type: "AWS::DynamoDB::GlobalTable",
        property_name: "KeySchema",
        value_rule_id: "E3032",
        owned_values: &[(StandardConditionalConstraint::MinItems, DedicatedConstraintValue::MinItems(2))],
        required_rule_id: None,
        context: Some("for a table with local secondary indexes"),
    },
    ConditionalConstraintRule {
        resource_type: "AWS::DynamoDB::Table",
        property_name: "AttributeDefinitions",
        value_rule_id: "E3032",
        owned_values: &[(StandardConditionalConstraint::MinItems, DedicatedConstraintValue::MinItems(2))],
        required_rule_id: None,
        context: Some("for a table with local secondary indexes"),
    },
    ConditionalConstraintRule {
        resource_type: "AWS::DynamoDB::Table",
        property_name: "KeySchema",
        value_rule_id: "E3032",
        owned_values: &[(StandardConditionalConstraint::MinItems, DedicatedConstraintValue::MinItems(2))],
        required_rule_id: None,
        context: Some("for a table with local secondary indexes"),
    },
    ConditionalConstraintRule {
        resource_type: "AWS::ApiGateway::Authorizer",
        property_name: "AuthorizerResultTtlInSeconds",
        value_rule_id: "E3718",
        owned_values: &[
            (StandardConditionalConstraint::Minimum, DedicatedConstraintValue::Minimum(0.0)),
            (StandardConditionalConstraint::Maximum, DedicatedConstraintValue::Maximum(3600.0)),
        ],
        required_rule_id: None,
        context: Some("for a TOKEN or REQUEST authorizer"),
    },
    ConditionalConstraintRule {
        resource_type: "AWS::RDS::DBCluster",
        property_name: "MasterUsername",
        value_rule_id: "E3002",
        owned_values: &[(StandardConditionalConstraint::NotEnum, DedicatedConstraintValue::NotEnum("admin"))],
        required_rule_id: None,
        context: Some("for a PostgreSQL-compatible engine, where it is a reserved word"),
    },
    ConditionalConstraintRule {
        resource_type: "AWS::RDS::DBInstance",
        property_name: "BackupRetentionPeriod",
        value_rule_id: "E3719",
        owned_values: &[(StandardConditionalConstraint::Maximum, DedicatedConstraintValue::Maximum(35.0))],
        required_rule_id: None,
        context: Some("for a non-Aurora engine"),
    },
];

#[derive(Clone, Copy)]
enum DedicatedConstraintValue {
    Pattern(&'static str),
    Minimum(f64),
    Maximum(f64),
    MinLength(u64),
    MinItems(u64),
    NotEnum(&'static str),
}

impl DedicatedConstraintValue {
    fn matches(self, schema: &PropSchema) -> bool {
        match self {
            Self::Pattern(expected) => schema.pattern.as_deref() == Some(expected),
            Self::Minimum(expected) => schema.minimum == Some(expected),
            Self::Maximum(expected) => schema.maximum == Some(expected),
            Self::MinLength(expected) => schema.min_length == Some(expected),
            Self::MinItems(expected) => schema.min_items == Some(expected),
            Self::NotEnum(expected) => schema.not_enum.iter().any(|value| value.as_str() == Some(expected)),
        }
    }

    fn matches_not_enum_value(self, value: &serde_json::Value) -> bool {
        matches!(self, Self::NotEnum(expected) if value.as_str() == Some(expected))
    }
}

/// Listener action order is service-defaulted when only one action exists, so
/// only the item-level `Order` requirement is excluded. Other requirements under
/// the action remain provider-owned constraints.
const BUNDLED_CONDITIONAL_DEFAULTED_ORDER_PROPERTIES: &[(&str, &str)] = &[
    ("AWS::ElasticLoadBalancingV2::Listener", "DefaultActions"),
    ("AWS::ElasticLoadBalancingV2::ListenerRule", "Actions"),
];

fn remove_defaulted_listener_order_requirement(
    resource_type: &str,
    property_name: &str,
    constraint: StandardConditionalConstraint,
    projected: &mut PropSchema,
) {
    if constraint != StandardConditionalConstraint::Required
        || !BUNDLED_CONDITIONAL_DEFAULTED_ORDER_PROPERTIES.contains(&(resource_type, property_name))
    {
        return;
    }
    if let Some(items) = projected.items.as_mut() {
        items.required.retain(|required| required != "Order");
    }
}

fn semantic_owned_constraint_values(
    resource_type: &str,
    property_name: &str,
    constraint: StandardConditionalConstraint,
) -> Vec<DedicatedConstraintValue> {
    let mut values = Vec::new();
    for rule in CONDITIONAL_CONSTRAINT_RULES
        .iter()
        .filter(|rule| rule.resource_type == resource_type && rule.property_name == property_name)
    {
        values.extend(
            rule.owned_values
                .iter()
                .filter_map(|(owned_constraint, value)| (*owned_constraint == constraint).then_some(*value)),
        );
    }
    values
}

fn conditional_constraint_rule(
    resource_type: &str,
    property_name: &str,
    constraint: StandardConditionalConstraint,
    schema: &PropSchema,
) -> Option<&'static ConditionalConstraintRule> {
    CONDITIONAL_CONSTRAINT_RULES.iter().find(|rule| {
        rule.resource_type == resource_type
            && rule.property_name == property_name
            && rule
                .owned_values
                .iter()
                .any(|(owned_constraint, expected)| *owned_constraint == constraint && expected.matches(schema))
    })
}

fn conditional_required_rule(resource_type: &str, property_name: &str) -> Option<&'static ConditionalConstraintRule> {
    CONDITIONAL_CONSTRAINT_RULES.iter().find(|rule| {
        rule.resource_type == resource_type && rule.property_name == property_name && rule.required_rule_id.is_some()
    })
}

const CONDITIONAL_FORMAT_RULE: &str = "__CONDITIONAL_FORMAT__";

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
enum StandardConditionalConstraint {
    BooleanSchema,
    Type,
    Enum,
    EnumCaseInsensitive,
    NotEnum,
    NotSchema,
    Contains,
    PropertyNames,
    SchemaDependencies,
    Const,
    Pattern,
    Format,
    Minimum,
    Maximum,
    ExclusiveMinimum,
    ExclusiveMaximum,
    MultipleOf,
    MinItems,
    MaxItems,
    MinProperties,
    MaxProperties,
    UniqueItems,
    UniqueKeys,
    MinLength,
    MaxLength,
    Required,
    AdditionalProperties,
    RequiredDependencies,
    ExcludedDependencies,
    RequiredOr,
    RequiredXor,
    AnyOf,
    OneOf,
}

impl StandardConditionalConstraint {
    #[cfg(test)]
    const ALL: [Self; 33] = [
        Self::BooleanSchema,
        Self::Type,
        Self::Enum,
        Self::EnumCaseInsensitive,
        Self::NotEnum,
        Self::NotSchema,
        Self::Contains,
        Self::PropertyNames,
        Self::SchemaDependencies,
        Self::Const,
        Self::Pattern,
        Self::Format,
        Self::Minimum,
        Self::Maximum,
        Self::ExclusiveMinimum,
        Self::ExclusiveMaximum,
        Self::MultipleOf,
        Self::MinItems,
        Self::MaxItems,
        Self::MinProperties,
        Self::MaxProperties,
        Self::UniqueItems,
        Self::UniqueKeys,
        Self::MinLength,
        Self::MaxLength,
        Self::Required,
        Self::AdditionalProperties,
        Self::RequiredDependencies,
        Self::ExcludedDependencies,
        Self::RequiredOr,
        Self::RequiredXor,
        Self::AnyOf,
        Self::OneOf,
    ];

    fn rule_id(self) -> &'static str {
        match self {
            Self::BooleanSchema => "F3017",
            Self::Type => "F3012",
            Self::Enum | Self::EnumCaseInsensitive => "W3030",
            Self::NotEnum | Self::Const => "F3030",
            Self::NotSchema | Self::Contains | Self::PropertyNames | Self::SchemaDependencies => "F3002",
            Self::Pattern => "F3031",
            Self::Format => CONDITIONAL_FORMAT_RULE,
            Self::MinItems | Self::MaxItems => "F3032",
            Self::MinProperties | Self::MaxProperties => "F3002",
            Self::UniqueItems => "F3037",
            Self::UniqueKeys => "F3002",
            Self::MinLength | Self::MaxLength => "F3033",
            Self::Minimum | Self::Maximum | Self::ExclusiveMinimum | Self::ExclusiveMaximum | Self::MultipleOf => {
                "F3034"
            }
            Self::Required => "F3003",
            Self::AdditionalProperties => "F3002",
            Self::RequiredDependencies => "F3021",
            Self::ExcludedDependencies => "F3020",
            Self::RequiredOr => "F3058",
            Self::RequiredXor => "F3014",
            Self::AnyOf => "F3017",
            Self::OneOf => "F3018",
        }
    }
}

fn direct_conditional_constraint(resolved: &PropSchema, constraint: StandardConditionalConstraint) -> PropSchema {
    let mut projected = PropSchema::default();
    match constraint {
        StandardConditionalConstraint::BooleanSchema => projected.boolean_schema = resolved.boolean_schema,
        StandardConditionalConstraint::Type => projected.prop_type.clone_from(&resolved.prop_type),
        StandardConditionalConstraint::Enum => projected.enum_values.clone_from(&resolved.enum_values),
        StandardConditionalConstraint::EnumCaseInsensitive => {
            projected.enum_case_insensitive.clone_from(&resolved.enum_case_insensitive);
        }
        StandardConditionalConstraint::NotEnum => projected.not_enum.clone_from(&resolved.not_enum),
        StandardConditionalConstraint::NotSchema => projected.not_schema.clone_from(&resolved.not_schema),
        StandardConditionalConstraint::Contains => projected.contains.clone_from(&resolved.contains),
        StandardConditionalConstraint::PropertyNames => projected
            .member_constraints
            .make_mut()
            .property_names
            .clone_from(&resolved.member_constraints.property_names),
        StandardConditionalConstraint::SchemaDependencies => {
            projected.schema_dependencies.clone_from(&resolved.schema_dependencies);
        }
        StandardConditionalConstraint::Const => projected.const_value.clone_from(&resolved.const_value),
        StandardConditionalConstraint::Pattern => projected.pattern.clone_from(&resolved.pattern),
        StandardConditionalConstraint::Format => projected.format.clone_from(&resolved.format),
        StandardConditionalConstraint::Minimum => projected.minimum = resolved.minimum,
        StandardConditionalConstraint::Maximum => projected.maximum = resolved.maximum,
        StandardConditionalConstraint::ExclusiveMinimum => projected.exclusive_minimum = resolved.exclusive_minimum,
        StandardConditionalConstraint::ExclusiveMaximum => projected.exclusive_maximum = resolved.exclusive_maximum,
        StandardConditionalConstraint::MultipleOf => projected.multiple_of = resolved.multiple_of,
        StandardConditionalConstraint::MinItems => projected.min_items = resolved.min_items,
        StandardConditionalConstraint::MaxItems => projected.max_items = resolved.max_items,
        StandardConditionalConstraint::MinProperties => projected.min_properties = resolved.min_properties,
        StandardConditionalConstraint::MaxProperties => projected.max_properties = resolved.max_properties,
        StandardConditionalConstraint::UniqueItems => projected.unique_items = resolved.unique_items,
        StandardConditionalConstraint::UniqueKeys => {
            projected.member_constraints.make_mut().unique_keys.clone_from(&resolved.member_constraints.unique_keys)
        }
        StandardConditionalConstraint::MinLength => projected.min_length = resolved.min_length,
        StandardConditionalConstraint::MaxLength => projected.max_length = resolved.max_length,
        StandardConditionalConstraint::Required => projected.required.clone_from(&resolved.required),
        StandardConditionalConstraint::AdditionalProperties => {
            projected.additional_properties = resolved.additional_properties;
            if resolved.additional_properties == Some(false) {
                projected.properties =
                    resolved.properties.keys().map(|name| (name.clone(), PropSchema::default())).collect();
                projected.pattern_properties = resolved
                    .pattern_properties
                    .keys()
                    .map(|pattern| (pattern.clone(), PropSchema::default()))
                    .collect();
            }
        }
        StandardConditionalConstraint::RequiredDependencies => {
            projected.dependent_required.clone_from(&resolved.dependent_required);
        }
        StandardConditionalConstraint::ExcludedDependencies => {
            projected.dependent_excluded.clone_from(&resolved.dependent_excluded);
        }
        StandardConditionalConstraint::RequiredOr => projected.required_or.clone_from(&resolved.required_or),
        StandardConditionalConstraint::RequiredXor => projected.required_xor.clone_from(&resolved.required_xor),
        StandardConditionalConstraint::AnyOf => projected.any_of.clone_from(&resolved.any_of),
        StandardConditionalConstraint::OneOf => projected.one_of.clone_from(&resolved.one_of),
    }
    projected
}

fn collect_direct_conditional_constraint_atoms(
    schema: &PropSchema,
    atoms: &mut BTreeSet<StandardConditionalConstraint>,
) {
    let PropSchema {
        diagnostic_rule: _,
        boolean_schema,
        ref_name: _,
        prop_type,
        enum_values,
        enum_case_insensitive,
        not_enum,
        not_schema,
        contains,
        member_constraints,
        const_value,
        pattern,
        minimum,
        maximum,
        exclusive_minimum,
        exclusive_maximum,
        multiple_of,
        min_length,
        max_length,
        min_items,
        max_items,
        unique_items,
        min_properties,
        max_properties,
        format,
        properties: _,
        required,
        required_present: _,
        all_of_present: _,
        direct_condition_present: _,
        additional_properties,
        pattern_properties: _,
        items: _,
        all_of: _,
        any_of,
        one_of,
        if_then_else: _,
        dependent_required,
        dependent_excluded,
        schema_dependencies,
        required_or,
        required_xor,
    } = schema;
    for (is_present, atom) in [
        (boolean_schema == &Some(false), StandardConditionalConstraint::BooleanSchema),
        (prop_type.is_some(), StandardConditionalConstraint::Type),
        (!enum_values.is_empty(), StandardConditionalConstraint::Enum),
        (!enum_case_insensitive.is_empty(), StandardConditionalConstraint::EnumCaseInsensitive),
        (!not_enum.is_empty(), StandardConditionalConstraint::NotEnum),
        (not_schema.is_some(), StandardConditionalConstraint::NotSchema),
        (contains.is_some(), StandardConditionalConstraint::Contains),
        (member_constraints.property_names.is_some(), StandardConditionalConstraint::PropertyNames),
        (const_value.is_some(), StandardConditionalConstraint::Const),
        (pattern.is_some(), StandardConditionalConstraint::Pattern),
        (format.is_some(), StandardConditionalConstraint::Format),
        (minimum.is_some(), StandardConditionalConstraint::Minimum),
        (maximum.is_some(), StandardConditionalConstraint::Maximum),
        (exclusive_minimum.is_some(), StandardConditionalConstraint::ExclusiveMinimum),
        (exclusive_maximum.is_some(), StandardConditionalConstraint::ExclusiveMaximum),
        (multiple_of.is_some(), StandardConditionalConstraint::MultipleOf),
        (min_items.is_some(), StandardConditionalConstraint::MinItems),
        (max_items.is_some(), StandardConditionalConstraint::MaxItems),
        (min_properties.is_some(), StandardConditionalConstraint::MinProperties),
        (max_properties.is_some(), StandardConditionalConstraint::MaxProperties),
        (unique_items == &Some(true), StandardConditionalConstraint::UniqueItems),
        (
            member_constraints.unique_keys.as_deref().is_some_and(|keys| !keys.is_empty()),
            StandardConditionalConstraint::UniqueKeys,
        ),
        (min_length.is_some(), StandardConditionalConstraint::MinLength),
        (max_length.is_some(), StandardConditionalConstraint::MaxLength),
        (!required.is_empty(), StandardConditionalConstraint::Required),
        (additional_properties.is_some(), StandardConditionalConstraint::AdditionalProperties),
        (!dependent_required.is_empty(), StandardConditionalConstraint::RequiredDependencies),
        (!dependent_excluded.is_empty(), StandardConditionalConstraint::ExcludedDependencies),
        (!schema_dependencies.is_empty(), StandardConditionalConstraint::SchemaDependencies),
        (!required_or.is_empty(), StandardConditionalConstraint::RequiredOr),
        (!required_xor.is_empty(), StandardConditionalConstraint::RequiredXor),
        (!any_of.is_empty(), StandardConditionalConstraint::AnyOf),
        (!one_of.is_empty(), StandardConditionalConstraint::OneOf),
    ] {
        if is_present {
            atoms.insert(atom);
        }
    }
}

fn collect_conditional_constraint_atoms(
    schema: &PropSchema,
    definitions: &HashMap<String, PropSchema>,
    depth: usize,
    model: &SemanticModel,
    atoms: &mut BTreeSet<StandardConditionalConstraint>,
) {
    if depth > MAX_MATCH_DEPTH {
        model.record_budget_exhaustion(BudgetKind::SchemaMatchDepth);
        return;
    }
    let resolved = schema.resolve(definitions);
    collect_direct_conditional_constraint_atoms(&resolved, atoms);
    for nested in resolved
        .properties
        .values()
        .chain(resolved.pattern_properties.values())
        .chain(resolved.schema_dependencies.values())
    {
        collect_conditional_constraint_atoms(nested, definitions, depth + 1, model, atoms);
    }
    for nested in resolved.contains.iter().chain(&resolved.member_constraints.property_names) {
        collect_conditional_constraint_atoms(nested, definitions, depth + 1, model, atoms);
    }
    if let Some(items) = &resolved.items {
        collect_conditional_constraint_atoms(items, definitions, depth + 1, model, atoms);
    }
    for branch in &resolved.all_of {
        collect_conditional_constraint_atoms(branch, definitions, depth + 1, model, atoms);
    }
    for conditional in &resolved.if_then_else {
        for branch in conditional.then_schema.iter().chain(conditional.else_schema.iter()) {
            collect_conditional_constraint_atoms(branch, definitions, depth + 1, model, atoms);
        }
    }
}

#[derive(Clone, Copy)]
enum ConditionalConstraintProjection<'a> {
    Excluding(&'a [DedicatedConstraintValue]),
    Only(DedicatedConstraintValue),
}

fn projected_direct_conditional_constraint(
    resolved: &PropSchema,
    constraint: StandardConditionalConstraint,
    projection: ConditionalConstraintProjection<'_>,
) -> PropSchema {
    let mut projected = direct_conditional_constraint(resolved, constraint);
    if constraint == StandardConditionalConstraint::NotEnum {
        match projection {
            ConditionalConstraintProjection::Excluding(current) => {
                projected.not_enum.retain(|value| !current.iter().any(|owner| owner.matches_not_enum_value(value)));
            }
            ConditionalConstraintProjection::Only(expected) => {
                projected.not_enum.retain(|value| expected.matches_not_enum_value(value));
            }
        }
        return projected;
    }
    let include = match projection {
        ConditionalConstraintProjection::Excluding(current) => {
            !current.iter().any(|expected| expected.matches(resolved))
        }
        ConditionalConstraintProjection::Only(expected) => expected.matches(resolved),
    };
    if include { projected } else { PropSchema::default() }
}

fn project_conditional_constraint(
    schema: &PropSchema,
    defs: &HashMap<String, PropSchema>,
    constraint: StandardConditionalConstraint,
    include_direct_constraint: bool,
    projection: ConditionalConstraintProjection<'_>,
    depth: usize,
    model: &SemanticModel,
) -> Option<PropSchema> {
    if depth > MAX_MATCH_DEPTH {
        model.record_budget_exhaustion(BudgetKind::SchemaMatchDepth);
        return None;
    }
    let resolved = schema.resolve(defs);
    let mut projected = if include_direct_constraint {
        projected_direct_conditional_constraint(&resolved, constraint, projection)
    } else {
        PropSchema::default()
    };

    // A semantic override owns a constraint on this property. Changing the instance
    // path starts a new property or item whose constraints keep their standard rules.
    if matches!(projection, ConditionalConstraintProjection::Excluding(_)) {
        let child_projection = ConditionalConstraintProjection::Excluding(&[]);
        for (keyword, nested_schema) in [
            ("contains", resolved.contains.as_deref()),
            ("propertyNames", resolved.member_constraints.property_names.as_deref()),
        ] {
            let Some(nested_schema) = nested_schema else {
                continue;
            };
            let Some(nested_projection) = project_conditional_constraint(
                nested_schema,
                defs,
                constraint,
                true,
                child_projection,
                depth + 1,
                model,
            ) else {
                continue;
            };
            match keyword {
                "contains" => projected.contains = Some(Box::new(nested_projection)),
                "propertyNames" => {
                    projected.member_constraints.make_mut().property_names = Some(Box::new(nested_projection))
                }
                _ => {}
            }
        }
        for (property_name, property_schema) in &resolved.properties {
            if let Some(property_projection) = project_conditional_constraint(
                property_schema,
                defs,
                constraint,
                true,
                child_projection,
                depth + 1,
                model,
            ) {
                projected.properties.insert(property_name.clone(), property_projection);
            }
        }
        for (pattern, property_schema) in &resolved.pattern_properties {
            if let Some(property_projection) = project_conditional_constraint(
                property_schema,
                defs,
                constraint,
                true,
                child_projection,
                depth + 1,
                model,
            ) {
                projected.pattern_properties.insert(pattern.clone(), property_projection);
            }
        }
        if let Some(items) = &resolved.items
            && let Some(item_projection) =
                project_conditional_constraint(items, defs, constraint, true, child_projection, depth + 1, model)
        {
            projected.items = Some(Box::new(item_projection));
        }
    }
    for (trigger, dependency_schema) in &resolved.schema_dependencies {
        if let Some(dependency_projection) =
            project_conditional_constraint(dependency_schema, defs, constraint, true, projection, depth + 1, model)
        {
            projected.schema_dependencies.insert(trigger.clone(), dependency_projection);
        }
    }
    for branch in &resolved.all_of {
        if let Some(branch_projection) =
            project_conditional_constraint(branch, defs, constraint, true, projection, depth + 1, model)
        {
            projected.all_of.push(branch_projection);
        }
    }
    for conditional in &resolved.if_then_else {
        let then_schema = conditional.then_schema.as_ref().and_then(|branch| {
            project_conditional_constraint(branch, defs, constraint, true, projection, depth + 1, model)
        });
        let else_schema = conditional.else_schema.as_ref().and_then(|branch| {
            project_conditional_constraint(branch, defs, constraint, true, projection, depth + 1, model)
        });
        if then_schema.is_some() || else_schema.is_some() {
            projected.if_then_else.push(IfThenElse {
                condition: conditional.condition.clone(),
                then_schema,
                else_schema,
                diagnostic_rule: conditional.diagnostic_rule.clone(),
                source: conditional.source,
                enforce_full_branch: true,
            });
        }
    }

    projected.constrains_value().then_some(projected)
}

fn is_direct_value_constraint(constraint: StandardConditionalConstraint) -> bool {
    matches!(
        constraint,
        StandardConditionalConstraint::BooleanSchema
            | StandardConditionalConstraint::Type
            | StandardConditionalConstraint::Enum
            | StandardConditionalConstraint::EnumCaseInsensitive
            | StandardConditionalConstraint::NotEnum
            | StandardConditionalConstraint::NotSchema
            | StandardConditionalConstraint::Contains
            | StandardConditionalConstraint::PropertyNames
            | StandardConditionalConstraint::SchemaDependencies
            | StandardConditionalConstraint::Const
            | StandardConditionalConstraint::Pattern
            | StandardConditionalConstraint::Format
            | StandardConditionalConstraint::Minimum
            | StandardConditionalConstraint::Maximum
            | StandardConditionalConstraint::ExclusiveMinimum
            | StandardConditionalConstraint::ExclusiveMaximum
            | StandardConditionalConstraint::MultipleOf
            | StandardConditionalConstraint::MinItems
            | StandardConditionalConstraint::MaxItems
            | StandardConditionalConstraint::MinProperties
            | StandardConditionalConstraint::MaxProperties
            | StandardConditionalConstraint::UniqueItems
            | StandardConditionalConstraint::UniqueKeys
            | StandardConditionalConstraint::MinLength
            | StandardConditionalConstraint::MaxLength
    )
}

#[allow(clippy::too_many_arguments)]
fn validate_direct_bundled_conditional_constraints(
    out: &mut Vec<Diagnostic>,
    model: &Arc<SemanticModel>,
    resource_id: &str,
    resource_type: &str,
    branch: &SubSchema,
    definitions: &HashMap<String, PropSchema>,
    base_path: &str,
) {
    let resolved = branch.resolve(definitions);
    let mut constraints = BTreeSet::new();
    collect_direct_conditional_constraint_atoms(&resolved, &mut constraints);
    let root_property = base_path.strip_prefix("Properties.").filter(|name| !name.contains('.'));
    let mut reusable_scenarios = None;
    for constraint in constraints.into_iter().filter(|constraint| is_direct_value_constraint(*constraint)) {
        let mut projected = direct_conditional_constraint(&resolved, constraint);
        let owner =
            root_property.and_then(|name| conditional_constraint_rule(resource_type, name, constraint, &resolved));
        if matches!(
            constraint,
            StandardConditionalConstraint::MinItems
                | StandardConditionalConstraint::MaxItems
                | StandardConditionalConstraint::UniqueItems
                | StandardConditionalConstraint::UniqueKeys
        ) {
            let first_diagnostic = out.len();
            validate_item_cardinality(
                out,
                model,
                resource_id,
                base_path,
                &projected,
                resolved.items.as_deref(),
                definitions,
            );
            if let Some(owner) = owner {
                for diagnostic in &mut out[first_diagnostic..] {
                    assign_diagnostic_rule(diagnostic, owner.value_rule_id);
                    if let Some(context) = owner.context {
                        diagnostic.message.push(' ');
                        diagnostic.message.push_str(context);
                    }
                }
            }
            continue;
        }
        let shared_scenarios =
            reusable_scenarios.get_or_insert_with(|| schema_value_scenarios_json_shared(model, resource_id, base_path));
        let reusable_scenario_slice = (!shared_scenarios.is_empty()).then_some(shared_scenarios.as_slice());
        if constraint == StandardConditionalConstraint::NotEnum
            && let Some(owner) = owner
        {
            let (owned, unowned): (Vec<_>, Vec<_>) = projected.not_enum.into_iter().partition(|value| {
                owner.owned_values.iter().any(|(_, expected)| expected.matches_not_enum_value(value))
            });
            projected.not_enum = owned;
            if !unowned.is_empty() {
                validate_conditional_constraint_values(
                    out,
                    model,
                    resource_id,
                    base_path,
                    &PropSchema { not_enum: unowned, ..Default::default() },
                    definitions,
                    reusable_scenario_slice,
                    constraint.rule_id(),
                    None,
                );
            }
        }
        validate_conditional_constraint_values(
            out,
            model,
            resource_id,
            base_path,
            &projected,
            definitions,
            reusable_scenario_slice,
            owner.map_or_else(|| constraint.rule_id(), |rule| rule.value_rule_id),
            owner.and_then(|rule| rule.context),
        );
    }
}

/// Enforces a bundled branch with standard schema rules while retaining the
/// explicit semantic-rule overrides and dedicated native-rule ownership.
#[allow(clippy::too_many_arguments)]
fn validate_bundled_conditional_constraints(
    out: &mut Vec<Diagnostic>,
    m: &Arc<SemanticModel>,
    rid: &str,
    resource_type: &str,
    actual_keys: &[String],
    branch: &SubSchema,
    defs: &HashMap<String, PropSchema>,
    base_path: &str,
    diagnostic_rule: Option<&DiagnosticRule>,
    excluded_required_properties: &[&str],
) {
    let is_targeted_extension = diagnostic_rule.is_some();
    if let Some(boolean_schema) = branch.boolean_schema {
        if !boolean_schema {
            out.push(build_diagnostic(
                "F3017",
                "Value is rejected by a false conditional branch",
                m,
                rid,
                base_path,
                None,
            ));
        }
        return;
    }

    let at_resource_root = base_path == KEY_PROPERTIES;
    let generic_required: Vec<String> = branch
        .required
        .iter()
        .filter(|property_name| {
            !excluded_required_properties.contains(&property_name.as_str())
                && (is_targeted_extension
                    || !at_resource_root
                    || conditional_required_rule(resource_type, property_name).is_none())
        })
        .cloned()
        .collect();

    validate_object_keys_inner(
        out,
        m,
        rid,
        resource_type,
        &branch.properties,
        defs,
        &generic_required,
        branch.additional_properties,
        &branch.pattern_properties,
        &branch.dependent_required,
        &branch.dependent_excluded,
        branch.schema_dependencies.as_map(),
        &branch.required_or,
        &branch.required_xor,
        &branch.all_of,
        &branch.any_of,
        &branch.one_of,
        actual_keys,
        base_path,
        None,
    );

    if at_resource_root {
        validate_owned_conditional_constraints(out, m, rid, resource_type, actual_keys, branch, defs, base_path);
    }
    validate_direct_bundled_conditional_constraints(out, m, rid, resource_type, branch, defs, base_path);

    for (property_name, property_schema) in &branch.properties {
        let property_path = format!("{base_path}.{property_name}");
        let resolved_property = property_schema.resolve(defs);
        // A false property schema forbids the key, even when its value is supplied
        // by a parameter. A branch that resolves to AWS::NoValue omits the key.
        if resolved_property.boolean_schema == Some(false) {
            if actual_keys.contains(property_name)
                && let Some(seed) = active_scenario_filter(m, rid)
            {
                let message = match (diagnostic_rule.map(|rule| rule.rule_id.as_str()), property_name.as_str()) {
                    (Some("E3719"), "BackupRetentionPeriod") => {
                        "Set BackupRetentionPeriod on the DB cluster when DBClusterIdentifier is specified".to_string()
                    }
                    _ => format!("Property '{property_name}' is not allowed in this configuration"),
                };
                for presence in property_presence_alternatives(m, rid, base_path, property_name, true, &seed) {
                    let mut world = seed.clone();
                    world.extend(presence);
                    out.push(build_diagnostic_conditional(
                        "F3017",
                        &message,
                        m,
                        rid,
                        &property_path,
                        None,
                        condition_map(&world),
                    ));
                }
            }
            continue;
        }
        let mut reusable_scenarios = None;
        let mut present_constraints = BTreeSet::new();
        collect_conditional_constraint_atoms(property_schema, defs, 0, m, &mut present_constraints);
        for constraint in present_constraints {
            let semantic_owned_values = if at_resource_root {
                semantic_owned_constraint_values(resource_type, property_name, constraint)
            } else {
                Vec::new()
            };
            let direct_is_owned = semantic_owned_values.iter().any(|expected| expected.matches(&resolved_property));
            let mut include_direct_constraint = true;
            if !direct_is_owned
                && matches!(
                    constraint,
                    StandardConditionalConstraint::MinItems
                        | StandardConditionalConstraint::MaxItems
                        | StandardConditionalConstraint::UniqueItems
                        | StandardConditionalConstraint::UniqueKeys
                )
            {
                let direct_constraint = direct_conditional_constraint(&resolved_property, constraint);
                if direct_constraint.constrains_value() {
                    validate_item_cardinality(
                        out,
                        m,
                        rid,
                        &property_path,
                        &direct_constraint,
                        resolved_property.items.as_deref(),
                        defs,
                    );
                    include_direct_constraint = false;
                }
            }
            let projection = ConditionalConstraintProjection::Excluding(&semantic_owned_values);
            let Some(mut projected) = project_conditional_constraint(
                property_schema,
                defs,
                constraint,
                include_direct_constraint,
                projection,
                0,
                m,
            ) else {
                continue;
            };
            if at_resource_root {
                remove_defaulted_listener_order_requirement(resource_type, property_name, constraint, &mut projected);
            }
            if !projected.constrains_value() {
                continue;
            }
            // A list remains an array in every member condition. For a type-only
            // constraint there is no reason to materialize the list's contents.
            if constraint == StandardConditionalConstraint::Type
                && projected.prop_type.as_ref().is_some_and(|types| types.names().any(|name| name == "array"))
                && !(PropSchema { prop_type: None, ..projected.clone() }).constrains_value()
                && outer_resolved_scenarios(m, rid, &property_path).iter().all(|(value, _)| {
                    matches!(value, ResolvedValue::List { .. })
                        || matches!(value, ResolvedValue::Concrete { value } if value.is_array())
                })
            {
                continue;
            }
            let shared_scenarios =
                reusable_scenarios.get_or_insert_with(|| schema_value_scenarios_json_shared(m, rid, &property_path));
            let reusable_scenario_slice = (!shared_scenarios.is_empty()).then_some(shared_scenarios.as_slice());
            validate_conditional_constraint_values(
                out,
                m,
                rid,
                &property_path,
                &projected,
                defs,
                reusable_scenario_slice,
                constraint.rule_id(),
                None,
            );
        }
    }
}

/// Enforces the required and value constraints of a selected conditional branch
/// whose properties have an owning rule in [`CONDITIONAL_CONSTRAINT_RULES`].
/// Every reachable scenario must satisfy the complete owned constraint.
#[allow(clippy::too_many_arguments)]
fn validate_owned_conditional_constraints(
    out: &mut Vec<Diagnostic>,
    m: &Arc<SemanticModel>,
    rid: &str,
    resource_type: &str,
    actual_keys: &[String],
    branch: &SubSchema,
    defs: &HashMap<String, PropSchema>,
    base_path: &str,
) {
    for rule in CONDITIONAL_CONSTRAINT_RULES.iter().filter(|rule| rule.resource_type == resource_type) {
        let property_name = rule.property_name;
        if branch.required.iter().any(|required| required == property_name) {
            validate_owned_conditional_required_property(out, m, rid, actual_keys, property_name, rule, base_path);
        }

        let Some(property_schema) = branch.properties.get(property_name) else {
            continue;
        };
        let property_path = format!("{base_path}.{property_name}");
        let shared_scenarios = schema_value_scenarios_json_shared(m, rid, &property_path);
        let reusable_scenarios = (!shared_scenarios.is_empty()).then_some(shared_scenarios.as_slice());
        for (value_constraint, expected_value) in rule.owned_values {
            let projection = ConditionalConstraintProjection::Only(*expected_value);
            let Some(constraint) =
                project_conditional_constraint(property_schema, defs, *value_constraint, true, projection, 0, m)
            else {
                continue;
            };
            validate_conditional_constraint_values(
                out,
                m,
                rid,
                &property_path,
                &constraint,
                defs,
                reusable_scenarios,
                rule.value_rule_id,
                rule.context,
            );
        }
    }
}

fn validate_owned_conditional_required_property(
    out: &mut Vec<Diagnostic>,
    m: &Arc<SemanticModel>,
    rid: &str,
    actual_keys: &[String],
    property_name: &str,
    rule: &ConditionalConstraintRule,
    base_path: &str,
) {
    let Some(rule_id) = rule.required_rule_id else {
        return;
    };
    let message = match rule.context {
        Some(context) => format!("'{property_name}' is a required property {context}"),
        None => format!("'{property_name}' is a required property"),
    };
    let suggested_fix = format!("Add '{property_name}'");

    if !actual_keys.iter().any(|key| key == property_name) {
        let Some(world) = merged_scenario_filter(&HashMap::new()) else {
            return;
        };
        out.push(build_diagnostic_conditional(
            rule_id,
            &message,
            m,
            rid,
            base_path,
            Some(&suggested_fix),
            condition_map(&world),
        ));
        return;
    }

    validate_required_property_scenarios(out, m, rid, base_path, property_name, rule_id, &message, &suggested_fix);
}

// A branch may narrow its property's unconditional enum. Record the constraints
// of the schema that actually rejected this value.
fn attach_enum_allowed_values(diagnostic: &mut Diagnostic, allowed: &[serde_json::Value]) {
    if !allowed.is_empty() {
        diagnostic.context = Some(ViolationContext {
            actual_value: None,
            expected_constraint: None,
            property: None,
            lifecycle: None,
            resolution_source: None,
            extra: Some(HashMap::from([("allowed_values".into(), serde_json::json!(allowed).into())])),
        });
    }
}

fn conditional_failure_schema<'a>(
    constraint: &'a PropSchema,
    definitions: &'a HashMap<String, PropSchema>,
    property_path: &str,
    failure_path: &str,
) -> Option<Cow<'a, PropSchema>> {
    let rest = failure_path.strip_prefix(property_path)?.strip_prefix('.').filter(|path| !path.is_empty());
    descend(constraint.resolve(definitions), rest, definitions)
}

fn conditional_failure_rule_id(
    default_rule_id: &'static str,
    constraint: &PropSchema,
    definitions: &HashMap<String, PropSchema>,
    property_path: &str,
    failure_path: &str,
) -> &'static str {
    if default_rule_id != CONDITIONAL_FORMAT_RULE {
        return default_rule_id;
    }
    conditional_failure_schema(constraint, definitions, property_path, failure_path)
        .as_deref()
        .and_then(|schema| schema.format.as_deref())
        .and_then(format_rule_for_format)
        .unwrap_or("E1103")
}

fn conditional_failure_value<'a>(
    value: &'a serde_json::Value,
    property_path: &str,
    failure_path: &str,
) -> Option<&'a serde_json::Value> {
    let relative_path = failure_path.strip_prefix(property_path)?.strip_prefix('.').unwrap_or("");
    conditional_failure_value_at(value, relative_path)
}

fn conditional_failure_value_at<'a>(
    value: &'a serde_json::Value,
    relative_path: &str,
) -> Option<&'a serde_json::Value> {
    if relative_path.is_empty() {
        return Some(value);
    }
    match value {
        serde_json::Value::Array(items) => {
            let (index, remaining) = relative_path.split_once('.').unwrap_or((relative_path, ""));
            conditional_failure_value_at(items.get(index.parse::<usize>().ok()?)?, remaining)
        }
        serde_json::Value::Object(properties) => {
            let mut boundary = relative_path.len();
            loop {
                if relative_path.is_char_boundary(boundary) {
                    let candidate = &relative_path[..boundary];
                    if let Some(property_value) = properties.get(candidate) {
                        let remaining = relative_path.get(boundary..)?.strip_prefix('.').unwrap_or("");
                        if let Some(found) = conditional_failure_value_at(property_value, remaining) {
                            return Some(found);
                        }
                    }
                }
                let previous_dot = relative_path[..boundary].rfind('.')?;
                boundary = previous_dot;
            }
        }
        _ => None,
    }
}

fn has_known_duplicate_items(
    m: &Arc<SemanticModel>,
    rid: &str,
    array_path: &str,
    items: &[serde_json::Value],
    conditions: &HashMap<String, bool>,
) -> bool {
    for (index, item) in items.iter().enumerate() {
        let item_path = append_property_path(array_path, &index.to_string());
        if item.is_null() || defer_value_constraints(m, rid, &item_path, item, conditions) {
            continue;
        }
        for (previous_index, previous) in items[..index].iter().enumerate() {
            let previous_path = append_property_path(array_path, &previous_index.to_string());
            if !previous.is_null()
                && previous == item
                && !defer_value_constraints(m, rid, &previous_path, previous, conditions)
            {
                return true;
            }
        }
    }
    false
}

fn conditional_failure_is_deferred(
    m: &Arc<SemanticModel>,
    rid: &str,
    property_path: &str,
    value: &serde_json::Value,
    conditions: &HashMap<String, bool>,
    rule_id: &str,
    reason: &CompositionFailureReason,
) -> bool {
    if matches!(rule_id, "F3002" | "F3003" | "F3014" | "F3020" | "F3021" | "F3032" | "F3058") {
        return false;
    }
    let Some(failure_value) = conditional_failure_value(value, property_path, &reason.property_path) else {
        return true;
    };
    if is_unresolved_intrinsic(failure_value) {
        return true;
    }
    match rule_id {
        "F3037" => failure_value
            .as_array()
            .is_none_or(|items| !has_known_duplicate_items(m, rid, &reason.property_path, items, conditions)),
        _ => defer_value_constraints(m, rid, &reason.property_path, failure_value, conditions),
    }
}

#[derive(Debug)]
struct ConditionalTypeCoercion {
    property_path: String,
    expected_type: String,
    description: String,
}

fn exact_type_schema_matches(
    value: &serde_json::Value,
    schema: &PropSchema,
    definitions: &HashMap<String, PropSchema>,
    depth: usize,
) -> bool {
    if depth > MAX_MATCH_DEPTH || value.is_null() {
        return true;
    }
    let resolved = schema.resolve(definitions);
    if let Some(property_type) = &resolved.prop_type
        && !type_matches(value, property_type)
    {
        return false;
    }
    if let Some(properties) = value.as_object() {
        for (name, child_schema) in &resolved.properties {
            if let Some(child_value) = properties.get(name)
                && !exact_type_schema_matches(child_value, child_schema, definitions, depth + 1)
            {
                return false;
            }
        }
        for (pattern, child_schema) in &resolved.pattern_properties {
            let Some(compiled) = compile_pattern(pattern) else {
                continue;
            };
            for (name, child_value) in properties {
                if compiled.is_match(name)
                    && !exact_type_schema_matches(child_value, child_schema, definitions, depth + 1)
                {
                    return false;
                }
            }
        }
    }
    if let Some(items) = value.as_array()
        && let Some(item_schema) = &resolved.items
        && items.iter().any(|item| !exact_type_schema_matches(item, item_schema, definitions, depth + 1))
    {
        return false;
    }
    if resolved.all_of.iter().any(|branch| !exact_type_schema_matches(value, branch, definitions, depth + 1)) {
        return false;
    }
    if !resolved.any_of.is_empty()
        && !resolved.any_of.iter().any(|branch| exact_type_schema_matches(value, branch, definitions, depth + 1))
    {
        return false;
    }
    if !resolved.one_of.is_empty()
        && resolved
            .one_of
            .iter()
            .filter(|branch| exact_type_schema_matches(value, branch, definitions, depth + 1))
            .count()
            != 1
    {
        return false;
    }
    true
}

fn collect_conditional_type_coercions(
    value: &serde_json::Value,
    schema: &PropSchema,
    definitions: &HashMap<String, PropSchema>,
    property_path: &str,
    depth: usize,
    coercions: &mut Vec<ConditionalTypeCoercion>,
) {
    if depth > MAX_MATCH_DEPTH || value.is_null() || is_unresolved_intrinsic(value) {
        return;
    }
    let resolved = schema.resolve(definitions);
    if let Some(property_type) = &resolved.prop_type
        && !type_matches(value, property_type)
        && let Some((expected_type, description)) = coercible_allowed_type(value, property_type)
    {
        coercions.push(ConditionalTypeCoercion {
            property_path: property_path.to_string(),
            expected_type,
            description,
        });
    }
    if let Some(properties) = value.as_object() {
        for (name, child_schema) in &resolved.properties {
            if let Some(child_value) = properties.get(name) {
                collect_conditional_type_coercions(
                    child_value,
                    child_schema,
                    definitions,
                    &append_property_path(property_path, name),
                    depth + 1,
                    coercions,
                );
            }
        }
        for (pattern, child_schema) in &resolved.pattern_properties {
            let Some(compiled) = compile_pattern(pattern) else {
                continue;
            };
            for (name, child_value) in properties {
                if compiled.is_match(name) {
                    collect_conditional_type_coercions(
                        child_value,
                        child_schema,
                        definitions,
                        &append_property_path(property_path, name),
                        depth + 1,
                        coercions,
                    );
                }
            }
        }
    }
    if let Some(items) = value.as_array()
        && let Some(item_schema) = &resolved.items
    {
        for (index, item) in items.iter().enumerate() {
            collect_conditional_type_coercions(
                item,
                item_schema,
                definitions,
                &append_property_path(property_path, &index.to_string()),
                depth + 1,
                coercions,
            );
        }
    }
    for branch in &resolved.all_of {
        collect_conditional_type_coercions(value, branch, definitions, property_path, depth + 1, coercions);
    }
    for branches in [&resolved.any_of, &resolved.one_of] {
        if branches.is_empty() {
            continue;
        }
        let exact_matches: Vec<&PropSchema> =
            branches.iter().filter(|branch| exact_type_schema_matches(value, branch, definitions, depth + 1)).collect();
        let selected: Vec<&PropSchema> = if exact_matches.is_empty() {
            branches.iter().filter(|branch| schema_value_matches(value, branch, definitions, depth + 1)).collect()
        } else {
            exact_matches
        };
        for branch in selected {
            collect_conditional_type_coercions(value, branch, definitions, property_path, depth + 1, coercions);
        }
    }
    for conditional in &resolved.if_then_else {
        let branch = match condition_schema_value_match_state(&conditional.condition, value, definitions, depth + 1) {
            ConditionMatchState::ProvenTrue => &conditional.then_schema,
            ConditionMatchState::ProvenFalse => &conditional.else_schema,
            ConditionMatchState::Unknown => continue,
        };
        if let Some(branch) = branch {
            collect_conditional_type_coercions(value, branch, definitions, property_path, depth + 1, coercions);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn validate_conditional_constraint_values(
    out: &mut Vec<Diagnostic>,
    m: &Arc<SemanticModel>,
    rid: &str,
    property_path: &str,
    constraint: &PropSchema,
    defs: &HashMap<String, PropSchema>,
    reusable_scenarios: Option<&[(serde_json::Value, HashMap<String, bool>)]>,
    rule_id: &'static str,
    context: Option<&str>,
) {
    let mut reported_messages: HashSet<(String, String, Vec<(String, bool)>)> = HashSet::new();
    let shared_storage;
    let owned_storage;
    let scenarios: &[(serde_json::Value, HashMap<String, bool>)] = if let Some(scenarios) = reusable_scenarios {
        scenarios
    } else {
        shared_storage = schema_value_scenarios_json_shared(m, rid, property_path);
        if shared_storage.is_empty() {
            owned_storage = validation_scenarios(m, rid, property_path, constraint);
            &owned_storage
        } else {
            shared_storage.as_slice()
        }
    };
    for (value, conditions) in scenarios {
        if value.is_null() || !is_satisfiable(m, conditions) || !scenario_consistent_with_filter(m, conditions) {
            continue;
        }
        let world = merged_scenario_filter(conditions).unwrap_or_else(|| conditions.clone());
        let canonical_world = canonical_assignment(&world);
        if rule_id == "F3012"
            && (is_unresolved_intrinsic(value) || defer_value_constraints(m, rid, property_path, value, conditions))
        {
            continue;
        }
        if rule_id == "F3012" {
            let mut coercions = Vec::new();
            collect_conditional_type_coercions(value, constraint, defs, property_path, 0, &mut coercions);
            for coercion in coercions {
                let message = format!(
                    "{} is not of type '{}' - automatically coerced ({})",
                    conditional_failure_value(value, property_path, &coercion.property_path)
                        .map(format_value)
                        .unwrap_or_else(|| format_value(value)),
                    coercion.expected_type,
                    coercion.description
                );
                if reported_messages.insert((message.clone(), coercion.property_path.clone(), canonical_world.clone()))
                {
                    out.push(build_diagnostic_conditional(
                        "W9003",
                        &message,
                        m,
                        rid,
                        &coercion.property_path,
                        None,
                        condition_map(&world),
                    ));
                }
            }
        }
        let reasons = schema_value_failure_reasons(value, constraint, defs, 0, property_path);
        for reason in reasons {
            let effective_rule_id =
                conditional_failure_rule_id(rule_id, constraint, defs, property_path, &reason.property_path);
            if conditional_failure_is_deferred(m, rid, property_path, value, conditions, effective_rule_id, &reason) {
                continue;
            }
            let message = match context {
                Some(context) => format!("{} {context}", reason.message),
                None => reason.message,
            };
            if reported_messages.insert((message.clone(), reason.property_path.clone(), canonical_world.clone())) {
                let mut diagnostic = build_diagnostic_conditional(
                    effective_rule_id,
                    &message,
                    m,
                    rid,
                    &reason.property_path,
                    None,
                    condition_map(&world),
                );
                if effective_rule_id == "W3030"
                    && let Some(schema) =
                        conditional_failure_schema(constraint, defs, property_path, &reason.property_path)
                {
                    let allowed =
                        if schema.enum_values.is_empty() { &schema.enum_case_insensitive } else { &schema.enum_values };
                    attach_enum_allowed_values(&mut diagnostic, allowed);
                }
                out.push(diagnostic);
            }
        }
    }
}

fn validate_lambda_timeout_without_capacity_provider(out: &mut Vec<Diagnostic>, m: &Arc<SemanticModel>) {
    let timeout_constraint =
        PropSchema { maximum: Some(LAMBDA_TIMEOUT_WITHOUT_CAPACITY_PROVIDER_MAXIMUM), ..Default::default() };
    let definitions = HashMap::new();
    let timeout_path = format!("{KEY_PROPERTIES}.{LAMBDA_TIMEOUT_PROPERTY}");
    let capacity_provider_path = format!("{KEY_PROPERTIES}.{LAMBDA_CAPACITY_PROVIDER_PROPERTY}");
    let property_paths = [timeout_path.as_str(), capacity_provider_path.as_str()];

    for resource_type in [LAMBDA_FUNCTION_TYPE, SAM_FUNCTION_TYPE] {
        for rid in m.resources_of_type(resource_type) {
            if !is_valid_logical_id(rid) {
                continue;
            }
            let Some(resource) = m.resources.get(rid.as_str()) else {
                continue;
            };
            let Some(assignments) = property_scenario_assignments(m, rid, &property_paths) else {
                continue;
            };

            for assignment in assignments {
                let _scenario_filter_scope = ScenarioFilterScope::enter(assignment.clone());
                let has_capacity_provider = resource.properties.contains_key(LAMBDA_CAPACITY_PROVIDER_PROPERTY)
                    && property_present_under(m, rid, KEY_PROPERTIES, LAMBDA_CAPACITY_PROVIDER_PROPERTY, &assignment);
                if has_capacity_provider {
                    continue;
                }
                validate_conditional_constraint_values(
                    out,
                    m,
                    rid,
                    &timeout_path,
                    &timeout_constraint,
                    &definitions,
                    None,
                    "E3717",
                    Some(LAMBDA_TIMEOUT_WITHOUT_CAPACITY_PROVIDER_CONTEXT),
                );
            }
        }
    }
}

fn collect_outer_resolved_scenarios(
    value: &ResolvedValue,
    assumptions: &HashMap<String, bool>,
    scenarios: &mut Vec<(ResolvedValue, HashMap<String, bool>)>,
) {
    match value {
        ResolvedValue::Conditional { condition, if_true, if_false } => match assumptions.get(condition) {
            Some(true) => collect_outer_resolved_scenarios(if_true, assumptions, scenarios),
            Some(false) => collect_outer_resolved_scenarios(if_false, assumptions, scenarios),
            None => {
                let mut true_assumptions = assumptions.clone();
                true_assumptions.insert(condition.clone(), true);
                collect_outer_resolved_scenarios(if_true, &true_assumptions, scenarios);
                let mut false_assumptions = assumptions.clone();
                false_assumptions.insert(condition.clone(), false);
                collect_outer_resolved_scenarios(if_false, &false_assumptions, scenarios);
            }
        },
        ResolvedValue::Enum { variants } => {
            for variant in variants {
                collect_outer_resolved_scenarios(variant, assumptions, scenarios);
            }
        }
        _ => scenarios.push((value.clone(), assumptions.clone())),
    }
}

fn outer_resolved_scenarios(
    model: &Arc<SemanticModel>,
    resource_id: &str,
    property_path: &str,
) -> Vec<(ResolvedValue, HashMap<String, bool>)> {
    let Some(value) = model.resolve_unexpanded(resource_id, property_path) else {
        return Vec::new();
    };
    let mut scenarios = Vec::new();
    collect_outer_resolved_scenarios(&value, &HashMap::new(), &mut scenarios);
    scenarios
}

fn outer_value_scenarios(value: &ResolvedValue) -> Vec<(serde_json::Value, HashMap<String, bool>)> {
    let mut resolved_scenarios = Vec::new();
    collect_outer_resolved_scenarios(value, &HashMap::new(), &mut resolved_scenarios);
    resolved_scenarios
        .into_iter()
        .filter_map(|(value, conditions)| match value {
            ResolvedValue::Reference { .. } | ResolvedValue::Dynamic { .. } | ResolvedValue::TypedDynamic { .. } => {
                None
            }
            ResolvedValue::Concrete { .. } | ResolvedValue::List { .. } | ResolvedValue::Map { .. } => {
                Some((resolved_value_to_json(&value), conditions))
            }
            ResolvedValue::Conditional { .. } | ResolvedValue::Enum { .. } => None,
        })
        .collect()
}

/// Whether a property's checks compare the whole composite value, so every
/// joint assignment of the conditions nested inside it must be materialized.
/// Item cardinality and uniqueness are not among them: `validate_item_cardinality`
/// reasons about member presence instead.
fn schema_requires_nested_value_scenarios(schema: &PropSchema) -> bool {
    schema.not_schema.is_some()
        || schema.contains.is_some()
        || !schema.schema_dependencies.is_empty()
        || compares_composite_value(schema)
}

fn compares_composite_value(schema: &PropSchema) -> bool {
    schema
        .enum_values
        .iter()
        .chain(&schema.enum_case_insensitive)
        .chain(&schema.not_enum)
        .chain(schema.const_value.as_ref())
        .any(|value| value.is_array() || value.is_object())
}

fn collect_projectable_member_fields(
    schema: &PropSchema,
    definitions: &HashMap<String, PropSchema>,
    fields: &mut BTreeSet<String>,
) -> bool {
    let schema = schema.resolve(definitions);
    if !schema.enum_values.is_empty()
        || !schema.enum_case_insensitive.is_empty()
        || !schema.not_enum.is_empty()
        || schema.contains.is_some()
        || schema.member_constraints.property_names.is_some()
        || schema.member_constraints.unique_keys.is_some()
        || schema.const_value.is_some()
        || schema.pattern.is_some()
        || schema.minimum.is_some()
        || schema.maximum.is_some()
        || schema.exclusive_minimum.is_some()
        || schema.exclusive_maximum.is_some()
        || schema.multiple_of.is_some()
        || schema.min_length.is_some()
        || schema.max_length.is_some()
        || schema.min_items.is_some()
        || schema.max_items.is_some()
        || schema.unique_items == Some(true)
        || schema.min_properties.is_some()
        || schema.max_properties.is_some()
        || schema.format.is_some()
        || schema.additional_properties.is_some()
        || !schema.pattern_properties.is_empty()
        || schema.items.is_some()
        || !schema.if_then_else.is_empty()
        || !schema.schema_dependencies.is_empty()
    {
        return false;
    }
    if schema.prop_type.as_ref().is_some_and(|property_type| !property_type.names().eq(["object"])) {
        return false;
    }
    fields.extend(schema.properties.keys().cloned());
    fields.extend(schema.required.iter().cloned());
    fields.extend(schema.required_or.iter().cloned());
    fields.extend(schema.required_xor.iter().cloned());
    for (trigger, required) in &schema.dependent_required {
        fields.insert(trigger.clone());
        fields.extend(required.iter().cloned());
    }
    for (trigger, excluded) in &schema.dependent_excluded {
        fields.insert(trigger.clone());
        fields.extend(excluded.iter().cloned());
    }
    schema
        .not_schema
        .as_deref()
        .into_iter()
        .chain(schema.all_of.iter())
        .chain(schema.any_of.iter())
        .chain(schema.one_of.iter())
        .all(|nested| collect_projectable_member_fields(nested, definitions, fields))
}

fn collect_projectable_array_member_fields(
    schema: &PropSchema,
    definitions: &HashMap<String, PropSchema>,
    fields: &mut BTreeSet<String>,
) -> bool {
    let schema = schema.resolve(definitions);
    if !schema.enum_values.is_empty()
        || !schema.enum_case_insensitive.is_empty()
        || !schema.not_enum.is_empty()
        || schema.member_constraints.property_names.is_some()
        || schema.member_constraints.unique_keys.is_some()
        || schema.const_value.is_some()
        || schema.pattern.is_some()
        || schema.minimum.is_some()
        || schema.maximum.is_some()
        || schema.exclusive_minimum.is_some()
        || schema.exclusive_maximum.is_some()
        || schema.multiple_of.is_some()
        || schema.min_length.is_some()
        || schema.max_length.is_some()
        || schema.unique_items == Some(true)
        || schema.min_properties.is_some()
        || schema.max_properties.is_some()
        || schema.format.is_some()
        || !schema.properties.is_empty()
        || !schema.required.is_empty()
        || schema.additional_properties.is_some()
        || !schema.pattern_properties.is_empty()
        || schema.items.is_some()
        || !schema.if_then_else.is_empty()
        || !schema.dependent_required.is_empty()
        || !schema.dependent_excluded.is_empty()
        || !schema.schema_dependencies.is_empty()
        || !schema.required_or.is_empty()
        || !schema.required_xor.is_empty()
    {
        return false;
    }
    if schema.prop_type.as_ref().is_some_and(|property_type| !property_type.names().eq(["array"])) {
        return false;
    }
    if let Some(contains) = &schema.contains
        && !collect_projectable_member_fields(contains, definitions, fields)
    {
        return false;
    }
    schema
        .not_schema
        .as_deref()
        .into_iter()
        .chain(schema.all_of.iter())
        .chain(schema.any_of.iter())
        .chain(schema.one_of.iter())
        .all(|nested| collect_projectable_array_member_fields(nested, definitions, fields))
}

fn composite_array_member_projection(
    schema: &PropSchema,
    definitions: &HashMap<String, PropSchema>,
) -> Option<Vec<String>> {
    if compares_composite_value(schema) || !schema.schema_dependencies.is_empty() {
        return None;
    }
    let composite_constraints =
        PropSchema { not_schema: schema.not_schema.clone(), contains: schema.contains.clone(), ..Default::default() };
    let mut fields = BTreeSet::new();
    (collect_projectable_array_member_fields(&composite_constraints, definitions, &mut fields) && !fields.is_empty())
        .then(|| fields.into_iter().collect())
}

fn projected_composite_scenarios(
    model: &Arc<SemanticModel>,
    resource_id: &str,
    property_path: &str,
    schema: &PropSchema,
    definitions: &HashMap<String, PropSchema>,
) -> Option<Vec<(serde_json::Value, HashMap<String, bool>)>> {
    let fields = composite_array_member_projection(schema, definitions)?;
    let field_names: Vec<&str> = fields.iter().map(String::as_str).collect();
    Some(
        model
            .resolve_list_scenarios_projected_fields(resource_id, property_path, &field_names)
            .into_iter()
            .map(|(value, conditions)| (resolved_value_to_json(&value), conditions))
            .collect(),
    )
}

fn validation_scenarios(
    model: &Arc<SemanticModel>,
    resource_id: &str,
    property_path: &str,
    schema: &PropSchema,
) -> Vec<(serde_json::Value, HashMap<String, bool>)> {
    if schema_requires_nested_value_scenarios(schema) {
        return model.resolve_scenarios_json(resource_id, property_path);
    }
    let Some(value) =
        model.resolve_deep(resource_id, property_path).or_else(|| model.resolve(resource_id, property_path).cloned())
    else {
        return model.resolve_scenarios_json(resource_id, property_path);
    };
    outer_value_scenarios(&value)
}

fn property_name_failure(name: &str, property_path: &str) -> CompositionFailureReason {
    CompositionFailureReason::new(
        format!("Property name '{name}' does not satisfy the property-name schema"),
        append_property_path(property_path, name),
    )
}

fn property_name_match_state(
    name: &str,
    name_schema: &PropSchema,
    definitions: &HashMap<String, PropSchema>,
    depth: usize,
) -> ConditionMatchState {
    schema_value_match_state(&serde_json::Value::String(name.to_owned()), name_schema, definitions, depth + 1)
}

fn evaluate_object_keys<'a>(
    keys: impl Iterator<Item = &'a String> + Clone,
    schema: &PropSchema,
    definitions: &HashMap<String, PropSchema>,
    depth: usize,
    property_path: &str,
) -> SchemaValueEvaluation {
    let mut evaluation = SchemaValueEvaluation { state: ConditionMatchState::ProvenTrue, reasons: Vec::new() };
    if schema.min_properties.is_some() || schema.max_properties.is_some() {
        let count = keys.clone().count() as u64;
        for bound in ItemCountBound::for_properties(schema).filter(|bound| bound.is_violated_by(count)) {
            evaluation.reasons.push(CompositionFailureReason::new(bound.property_count_message(count), property_path));
        }
    }
    if let Some(name_schema) = &schema.member_constraints.property_names {
        for name in keys {
            match property_name_match_state(name, name_schema, definitions, depth) {
                ConditionMatchState::ProvenTrue => {}
                ConditionMatchState::Unknown => evaluation.state = ConditionMatchState::Unknown,
                ConditionMatchState::ProvenFalse => evaluation.reasons.push(property_name_failure(name, property_path)),
            }
        }
    }
    if !evaluation.reasons.is_empty() {
        evaluation.state = ConditionMatchState::ProvenFalse;
    }
    evaluation
}

fn validate_object_key_constraints(
    out: &mut Vec<Diagnostic>,
    model: &Arc<SemanticModel>,
    resource_id: &str,
    property_path: &str,
    schema: &PropSchema,
    definitions: &HashMap<String, PropSchema>,
) {
    let mut failure_worlds: BTreeMap<CompositionFailureReason, Vec<HashMap<String, bool>>> = BTreeMap::new();
    for (object, conditions) in outer_resolved_scenarios(model, resource_id, property_path) {
        let Some(world) = merged_scenario_filter(&conditions) else { continue };
        if !assignment_is_proven_satisfiable(model, &world) {
            continue;
        }
        match &object {
            ResolvedValue::Map { entries } if !(entries.len() == 1 && is_intrinsic_key(&entries[0].key)) => {
                if let Some(name_schema) = &schema.member_constraints.property_names {
                    for entry in entries {
                        if property_name_match_state(&entry.key, name_schema, definitions, 0)
                            != ConditionMatchState::ProvenFalse
                        {
                            continue;
                        }
                        let failure = property_name_failure(&entry.key, property_path);
                        // Only the conditions wrapping this member can remove its name.
                        let mut alternatives = Vec::new();
                        collect_outer_resolved_scenarios(&entry.value, &world, &mut alternatives);
                        failure_worlds.entry(failure).or_default().extend(
                            alternatives
                                .into_iter()
                                .filter(|(value, assumptions)| {
                                    !is_resolved_null(value) && assignment_is_proven_satisfiable(model, assumptions)
                                })
                                .map(|(_, assumptions)| assumptions),
                        );
                    }
                }
                if schema.min_properties.is_some() || schema.max_properties.is_some() {
                    let members: Vec<_> = entries.iter().map(|entry| ContainerMember::from(&entry.value)).collect();
                    for (bound, count, witness) in
                        member_count_violations(model, &members, &world, ItemCountBound::for_properties(schema))
                    {
                        let failure = CompositionFailureReason::new(bound.property_count_message(count), property_path);
                        failure_worlds.entry(failure).or_default().push(witness);
                    }
                }
            }
            ResolvedValue::Concrete { value }
                if !is_unresolved_intrinsic(value) && !is_unresolved_value_marker(value) =>
            {
                if let Some(properties) = value.as_object() {
                    let keys = properties.iter().filter(|(_, value)| !value.is_null()).map(|(name, _)| name);
                    for failure in evaluate_object_keys(keys, schema, definitions, 0, property_path).reasons {
                        failure_worlds.entry(failure).or_default().push(world.clone());
                    }
                }
            }
            _ => {}
        }
    }
    for (failure, mut worlds) in failure_worlds {
        minimize_key_scenario_assignments(&mut worlds);
        for world in worlds {
            out.push(build_diagnostic_conditional(
                "F3002",
                &failure.message,
                model,
                resource_id,
                &failure.property_path,
                None,
                condition_map(&world),
            ));
        }
    }
}

fn validate_prop(
    out: &mut Vec<Diagnostic>,
    store: &CompiledSchemaStore,
    m: &Arc<SemanticModel>,
    rid: &str,
    rtype: &str,
    prop_path: &str,
    schema: &PropSchema,
    defs: &HashMap<String, PropSchema>,
    region: Option<&str>,
) {
    let scenarios = validation_scenarios(m, rid, prop_path, schema);

    if let Some(boolean_schema) = schema.boolean_schema {
        if !boolean_schema {
            if scenarios.is_empty() {
                out.push(build_diagnostic("F3017", "Property is rejected by a false schema", m, rid, prop_path, None));
            } else {
                for (value, conditions) in &scenarios {
                    if is_satisfiable(m, conditions) && !value.is_null() {
                        out.push(build_diagnostic_conditional(
                            "F3017",
                            "Property is rejected by a false schema",
                            m,
                            rid,
                            prop_path,
                            None,
                            condition_map(conditions),
                        ));
                    }
                }
            }
        }
        return;
    }

    if scenarios.is_empty() {
        validate_reference_type(out, store, m, rid, prop_path, schema);
    }

    let res_suffix = describe_resolution(m, rid, prop_path).map(|s| format!(" (from {})", s)).unwrap_or_default();

    // Type check - coerce before rejecting since string↔number, string↔boolean,
    // bool→string, number→string are silently coerced at deploy time.
    // Successful coercion → Warn; failed coercion → Fatal.
    if let Some(ref pt) = schema.prop_type {
        let is_packaging_path = PACKAGING_PROPERTY_PATHS.iter().any(|(rt, pp)| *rt == rtype && *pp == prop_path);
        // Skip type checks for array elements whose parent array or the element itself
        // came from an intrinsic function - those are validated by function-specific rules.
        let from_intrinsic = m.is_from_intrinsic(rid, prop_path)
            || prop_path
                .rsplit_once('.')
                .and_then(|(parent, seg)| seg.parse::<usize>().ok().map(|_| parent))
                .is_some_and(|parent| m.is_from_intrinsic(rid, parent));
        // A property whose value embeds an `Fn::If` expands into one scenario per
        // branch. When the value is the wrong type at the property level (e.g. a
        // list where an object is required), every branch fails the same check,
        // which would emit the same type diagnostic once per branch. Track the
        // (rule, expected-type) pairs already reported for this path so the
        // property-level mismatch is reported once, as a single observable error.
        let mut emitted_type_errors: HashSet<(String, String)> = HashSet::new();
        for (val, conds) in &scenarios {
            if !is_satisfiable(m, conds) || val.is_null() || defer_value_constraints(m, rid, prop_path, val, conds) {
                continue;
            }
            // Skip unresolved/malformed intrinsics - already validated by structure rules
            if is_unresolved_intrinsic(val) {
                continue;
            }
            // Skip packaging properties when value is a string - valid with `package` command
            if is_packaging_path && val.is_string() {
                continue;
            }
            // Skip elements from intrinsic-resolved arrays
            if from_intrinsic {
                continue;
            }
            if !type_matches(val, pt) {
                if let Some((expected, description)) = coercible_allowed_type(val, pt) {
                    if emitted_type_errors.insert(("W9003".to_string(), expected.clone())) {
                        out.push(build_diagnostic_conditional(
                            "W9003",
                            &format!(
                                "{}{} is not of type '{}' - automatically coerced ({})",
                                format_value(val),
                                res_suffix,
                                expected,
                                description
                            ),
                            m,
                            rid,
                            prop_path,
                            None,
                            condition_map(conds),
                        ));
                    }
                } else {
                    let expected = pt.names().collect::<Vec<_>>().join("|");
                    if emitted_type_errors.insert(("F3012".to_string(), expected.clone())) {
                        out.push(build_diagnostic_conditional(
                            "F3012",
                            &format!("{}{} is not of type '{}'", format_value(val), res_suffix, expected),
                            m,
                            rid,
                            prop_path,
                            None,
                            condition_map(conds),
                        ));
                    }
                }
            }
        }
    }

    let general_constraints =
        PropSchema { not_schema: schema.not_schema.clone(), contains: schema.contains.clone(), ..Default::default() };
    if general_constraints.constrains_value() {
        let projected = projected_composite_scenarios(m, rid, prop_path, schema, defs);
        let (constraint_scenarios, is_projected) = match &projected {
            Some(projected_scenarios) => (projected_scenarios.as_slice(), true),
            None => (scenarios.as_slice(), false),
        };
        for (value, conditions) in constraint_scenarios {
            let should_defer = !is_projected && defer_value_constraints(m, rid, prop_path, value, conditions);
            if !is_satisfiable(m, conditions) || value.is_null() || should_defer {
                continue;
            }
            for failure in schema_value_failure_reasons(value, &general_constraints, defs, 0, prop_path) {
                out.push(build_diagnostic_conditional(
                    "F3002",
                    &failure.message,
                    m,
                    rid,
                    &failure.property_path,
                    None,
                    condition_map(conditions),
                ));
            }
        }
    }

    if schema.min_properties.is_some()
        || schema.max_properties.is_some()
        || schema.member_constraints.property_names.is_some()
    {
        validate_object_key_constraints(out, m, rid, prop_path, schema, defs);
    }

    if !schema.enum_values.is_empty() {
        let prop_name = prop_path.strip_prefix("Properties.").unwrap_or(prop_path);
        // The regional allowed set for the effective scope: the configured region,
        // or the union of all regions when none is configured (so a value valid in
        // any region is accepted rather than only the platform default).
        let regional = store.region_enums().allowed_values(rtype, prop_name, region);
        for (val, conds) in &scenarios {
            if !is_satisfiable(m, conds)
                || val.is_null()
                || value_depends_on_overridable_template_parameter_in_scenario(m, rid, prop_path, conds)
            {
                continue;
            }
            let matches = if let Some(regional_vals) = &regional {
                val.as_str().map(|s| regional_vals.contains(&s)).unwrap_or(false)
                    || enum_matches(val, &schema.enum_values)
            } else {
                enum_matches(val, &schema.enum_values)
            };
            if !matches {
                // Enum sets are snapshots of what a service accepts today; AWS adds
                // new values over time, so a value absent from the compiled schema may
                // still deploy successfully. Reporting this as a Warning (rather than a
                // guaranteed-failure Fatal) lets templates using a newer value proceed
                // and stay suppressible.
                let enum_desc = if regional.is_some() {
                    format!("allowed values for region '{}'", region_enums::region_label(region))
                } else {
                    format_allowed_values(&schema.enum_values)
                };
                let mut diagnostic = build_diagnostic_conditional(
                    "W3030",
                    &format!("{}{} is not one of {}", format_value(val), res_suffix, enum_desc),
                    m,
                    rid,
                    prop_path,
                    None,
                    condition_map(conds),
                );
                attach_enum_allowed_values(&mut diagnostic, &schema.enum_values);
                out.push(diagnostic);
            }
        }
    }

    if !schema.enum_case_insensitive.is_empty() {
        for (val, conds) in &scenarios {
            if !is_satisfiable(m, conds)
                || val.is_null()
                || value_depends_on_overridable_template_parameter_in_scenario(m, rid, prop_path, conds)
            {
                continue;
            }
            if !enum_matches_case_insensitive(val, &schema.enum_case_insensitive) {
                // Same open-world Warning treatment as the exact-match enum
                // check above; the suffix tells the author any casing of the
                // listed values is accepted.
                let mut diagnostic = build_diagnostic_conditional(
                    "W3030",
                    &format!(
                        "{}{} is not one of {} (case-insensitive)",
                        format_value(val),
                        res_suffix,
                        format_allowed_values(&schema.enum_case_insensitive)
                    ),
                    m,
                    rid,
                    prop_path,
                    None,
                    condition_map(conds),
                );
                attach_enum_allowed_values(&mut diagnostic, &schema.enum_case_insensitive);
                out.push(diagnostic);
            }
        }
    }

    if !schema.not_enum.is_empty() {
        for (val, conds) in &scenarios {
            if !is_satisfiable(m, conds) || val.is_null() || defer_value_constraints(m, rid, prop_path, val, conds) {
                continue;
            }
            if enum_matches(val, &schema.not_enum) {
                out.push(build_diagnostic_conditional(
                    "F3030",
                    &format!("{} must not be one of {}", format_value(val), format_allowed_values(&schema.not_enum)),
                    m,
                    rid,
                    prop_path,
                    None,
                    condition_map(conds),
                ));
            }
        }
    }

    if let Some(ref cv) = schema.const_value {
        for (val, conds) in &scenarios {
            if !is_satisfiable(m, conds) || val.is_null() || defer_value_constraints(m, rid, prop_path, val, conds) {
                continue;
            }
            if !scalar_eq(val, cv) {
                out.push(build_diagnostic_conditional(
                    "F3030",
                    &format!("{} was expected", cv),
                    m,
                    rid,
                    prop_path,
                    None,
                    condition_map(conds),
                ));
            }
        }
    }

    let mut schema_pattern_failures = Vec::new();
    if let Some(ref pat) = schema.pattern
        && let Some(re) = compile_pattern(pat)
    {
        // A value computed by an intrinsic (Fn::Sub/Fn::Join building, say, an S3
        // bucket name from AWS::Region) can't be pattern-checked the way a written
        // literal can, since its final value is only known at deploy time. Those
        // are covered by the Warning-level intrinsic rules rather than this Fatal
        // pattern check, so skip both parameter-sourced and intrinsic-sourced
        // values here.
        for (val, conds) in &scenarios {
            if !is_satisfiable(m, conds)
                || val.is_null()
                || m.is_from_intrinsic(rid, prop_path)
                || defer_value_constraints(m, rid, prop_path, val, conds)
            {
                continue;
            }
            if let Some(s) = coerce_to_string(val) {
                if s.contains("{{") && s.contains("resolve") {
                    continue;
                }
                if !re.is_match(&s) {
                    out.push(build_diagnostic_conditional(
                        "F3031",
                        &format!("{} does not match pattern '{}'", format_value(val), pat),
                        m,
                        rid,
                        prop_path,
                        None,
                        condition_map(conds),
                    ));
                    schema_pattern_failures.push((val.clone(), conds.clone()));
                }
            }
        }
    }

    if let Some(ref fmt) = schema.format {
        validate_format(out, m, rid, prop_path, fmt, &scenarios, &schema_pattern_failures);
    }

    for (val, conds) in &scenarios {
        if !is_satisfiable(m, conds) || val.is_null() || defer_value_constraints(m, rid, prop_path, val, conds) {
            continue;
        }
        let Some(n) = coerce_to_number(val) else {
            continue;
        };
        if n < 0.0
            && schema.minimum.is_none_or(|min| n >= min)
            && matches!(
                rtype,
                "AWS::EC2::SecurityGroup" | "AWS::EC2::SecurityGroupIngress" | "AWS::EC2::SecurityGroupEgress"
            )
            && let Some((parent, "FromPort" | "ToPort")) = prop_path.rsplit_once('.')
        {
            let protocol_path = append_property_path(parent, "IpProtocol");
            for (protocol, protocol_conditions) in m.resolve_scenarios_json_shared(rid, &protocol_path).iter() {
                let Some(world) = try_merge_assignments(conds, protocol_conditions) else { continue };
                if coerce_to_string(protocol).is_some_and(|protocol| {
                    matches!(protocol.to_ascii_lowercase().as_str(), "tcp" | "udp" | "6" | "17")
                }) && !defer_value_constraints(m, rid, &protocol_path, protocol, &world)
                    && is_satisfiable(m, &world)
                {
                    let mut diagnostic = build_diagnostic_conditional(
                        "F3034",
                        &format!("{n} is below the minimum TCP or UDP port of 0"),
                        m,
                        rid,
                        prop_path,
                        None,
                        condition_map(&world),
                    );
                    diagnostic.context = Some(ViolationContext {
                        actual_value: Some(val.clone().into()),
                        expected_constraint: None,
                        property: None,
                        lifecycle: None,
                        resolution_source: None,
                        extra: Some(HashMap::from([("minimum".into(), serde_json::json!(0).into())])),
                    });
                    out.push(diagnostic);
                }
            }
        }
        if let Some(max) = schema.maximum
            && n > max
        {
            out.push(build_diagnostic_conditional(
                "F3034",
                &format!("{} is greater than the maximum of {}", n, max),
                m,
                rid,
                prop_path,
                None,
                condition_map(conds),
            ));
        }
        if let Some(min) = schema.minimum
            && n < min
        {
            out.push(build_diagnostic_conditional(
                "F3034",
                &format!("{} is less than the minimum of {}", n, min),
                m,
                rid,
                prop_path,
                None,
                condition_map(conds),
            ));
        }
        if let Some(emax) = schema.exclusive_maximum
            && n >= emax
        {
            out.push(build_diagnostic_conditional(
                "F3034",
                &format!("{} is >= exclusive maximum {}", n, emax),
                m,
                rid,
                prop_path,
                None,
                condition_map(conds),
            ));
        }
        if let Some(emin) = schema.exclusive_minimum
            && n <= emin
        {
            out.push(build_diagnostic_conditional(
                "F3034",
                &format!("{} is <= exclusive minimum {}", n, emin),
                m,
                rid,
                prop_path,
                None,
                condition_map(conds),
            ));
        }
        if let Some(mult) = schema.multiple_of
            && mult > 0.0
        {
            // Tolerant check for floating-point multipleOf: compute the
            // remainder and accept if it is within a small epsilon of zero
            // or the divisor itself (handles e.g. 0.3 / 0.1 = 2.9999...).
            let remainder = (n / mult).round() * mult - n;
            let epsilon = mult * 1e-9;
            if remainder.abs() > epsilon && (mult - remainder.abs()).abs() > epsilon {
                out.push(build_diagnostic_conditional(
                    "F3034",
                    &format!("{} is not a multiple of {}", n, mult),
                    m,
                    rid,
                    prop_path,
                    None,
                    condition_map(conds),
                ));
            }
        }
    }

    if schema.min_length.is_some() || schema.max_length.is_some() {
        for (val, conds) in &scenarios {
            if !is_satisfiable(m, conds)
                || val.is_null()
                || m.is_from_intrinsic(rid, prop_path)
                || defer_value_constraints(m, rid, prop_path, val, conds)
            {
                continue;
            }
            let Some(s) = coerce_to_string(val) else {
                continue;
            };
            let len = s.chars().count() as u64;
            if let Some(max) = schema.max_length
                && len > max
            {
                out.push(build_diagnostic_conditional(
                    "F3033",
                    &format!("length {} exceeds maximum {}", len, max),
                    m,
                    rid,
                    prop_path,
                    None,
                    condition_map(conds),
                ));
            }
            if let Some(min) = schema.min_length
                && len < min
            {
                out.push(build_diagnostic_conditional(
                    "F3033",
                    &format!("length {} is below minimum {}", len, min),
                    m,
                    rid,
                    prop_path,
                    None,
                    condition_map(conds),
                ));
            }
        }
    }

    if schema.min_items.is_some()
        || schema.max_items.is_some()
        || schema.unique_items == Some(true)
        || schema.member_constraints.unique_keys.is_some()
    {
        validate_item_cardinality(out, m, rid, prop_path, schema, schema.items.as_deref(), defs);
    }

    let has_nested_constraints = !schema.properties.is_empty()
        || !schema.required.is_empty()
        || !schema.pattern_properties.is_empty()
        || !schema.dependent_required.is_empty()
        || !schema.dependent_excluded.is_empty()
        || !schema.schema_dependencies.is_empty()
        || !schema.required_or.is_empty()
        || !schema.required_xor.is_empty()
        || !schema.all_of.is_empty()
        || !schema.any_of.is_empty()
        || !schema.one_of.is_empty()
        || !schema.if_then_else.is_empty()
        || schema.additional_properties.is_some();
    if has_nested_constraints {
        // Each conditional list item has its own set of required keys and authored source location.
        let (required_or, required_xor): (&[String], &[String]) =
            if (!schema.required.is_empty() || !schema.required_or.is_empty() || !schema.required_xor.is_empty())
                && prop_path.split('.').any(|segment| segment == "{}" || segment.parse::<usize>().is_ok())
            {
                validate_list_item_requirements(out, m, rid, prop_path, schema);
                (&[], &[])
            } else {
                validate_nested_required_properties(out, m, rid, prop_path, &schema.required);
                (&schema.required_or, &schema.required_xor)
            };
        let nested_keys = collect_keys_deep(m, rid, prop_path);
        if !nested_keys.is_empty() {
            validate_object_keys_inner(
                out,
                m,
                rid,
                rtype,
                &schema.properties,
                defs,
                &[],
                schema.additional_properties,
                &schema.pattern_properties,
                &schema.dependent_required,
                &schema.dependent_excluded,
                schema.schema_dependencies.as_map(),
                required_or,
                required_xor,
                &schema.all_of,
                &schema.any_of,
                &schema.one_of,
                &nested_keys,
                prop_path,
                None,
            );
        } else if !matches!(m.resolve_deep(rid, prop_path), Some(ResolvedValue::Conditional { .. })) {
            // Conditional objects have no single concrete key set for this fallback;
            // required children were handled above and composition keeps its own
            // condition-assignment analysis.
            for (val, _conds) in m.resolve_scenarios_shared(rid, prop_path).iter() {
                if let ResolvedValue::Concrete { value } = val
                    && let Some(obj) = value.as_object()
                {
                    let keys: Vec<String> = obj.keys().cloned().collect();
                    validate_object_keys_inner(
                        out,
                        m,
                        rid,
                        rtype,
                        &schema.properties,
                        defs,
                        &[],
                        schema.additional_properties,
                        &schema.pattern_properties,
                        &schema.dependent_required,
                        &schema.dependent_excluded,
                        schema.schema_dependencies.as_map(),
                        required_or,
                        required_xor,
                        &schema.all_of,
                        &schema.any_of,
                        &schema.one_of,
                        &keys,
                        prop_path,
                        None,
                    );
                }
            }
        }

        if !schema.if_then_else.is_empty() {
            let nested_key_scenarios = object_key_scenarios(m, rid, prop_path);
            if !nested_key_scenarios.is_empty() {
                validate_conditional_branches(
                    out,
                    m,
                    rid,
                    rtype,
                    &schema.if_then_else,
                    defs,
                    prop_path,
                    &nested_key_scenarios,
                    0,
                );
            }
        }

        let has_composition = !schema.all_of.is_empty()
            || !schema.any_of.is_empty()
            || !schema.one_of.is_empty()
            || !schema.if_then_else.is_empty();
        if has_composition && scenarios.iter().any(|(value, _)| !value.is_object() && !value.is_null()) {
            // Object-key validation covers objects. Composition on an array applies to the
            // list as a whole, in addition to any constraints applied to individual items.
            let expanded;
            let composition_scenarios =
                if scenarios.iter().any(|(value, _)| value.is_array() && json_contains_markers(value)) {
                    expanded = m
                        .resolve_scenarios_shared(rid, prop_path)
                        .iter()
                        .map(|(value, conditions)| (resolved_value_to_json(value), conditions.clone()))
                        .collect::<Vec<_>>();
                    expanded.as_slice()
                } else {
                    scenarios.as_slice()
                };
            validate_prop_composition(
                out,
                m,
                rid,
                rtype,
                prop_path,
                schema,
                defs,
                composition_scenarios.iter().filter(|(value, _)| !value.is_object() && !value.is_null()),
            );
        }
        for (pn, ps) in &schema.properties {
            let resolved = ps.resolve(defs);
            let sub_path = format!("{}.{}", prop_path, pn);
            // A directly resolvable sub-property is authored; only when it is not
            // (a `Properties` block wrapped in `Fn::If`) do the scenarios decide,
            // so the expansion is not paid merely to learn that a value exists.
            if m.resolve_deep(rid, &sub_path).is_some() || !m.resolve_scenarios_json(rid, &sub_path).is_empty() {
                validate_prop(out, store, m, rid, rtype, &sub_path, &resolved, defs, region);
            }
        }
    }

    if let Some(ref item_schema) = schema.items {
        let resolved = item_schema.resolve(defs);
        // Use per-index paths instead of wildcard {} to avoid dedup mismatches
        let mut did_per_index = false;
        {
            let arr_len = match m.resolve_deep(rid, prop_path).or_else(|| m.resolve(rid, prop_path).cloned()) {
                Some(ResolvedValue::List { items }) => Some(items.len()),
                Some(ResolvedValue::Concrete { value: ref v }) if v.is_array() => Some(v.as_array().unwrap().len()),
                _ => None,
            };
            if let Some(len) = arr_len {
                did_per_index = true;
                for idx in 0..len {
                    let idx_path = format!("{}.{}", prop_path, idx);
                    validate_prop(out, store, m, rid, rtype, &idx_path, &resolved, defs, region);
                }
            } else {
                validate_prop(out, store, m, rid, rtype, &format!("{}.{{}}", prop_path), &resolved, defs, region);
            }
        }
        if !did_per_index && (!resolved.dependent_excluded.is_empty() || !resolved.dependent_required.is_empty()) {
            validate_array_item_constraints(out, m, rid, prop_path, &resolved);
        }
    }
}

/// Checks `minItems`, `maxItems` and `uniqueItems` from member presence.
///
/// Members gated by `Fn::If` over `AWS::NoValue` are decided one member at a
/// time instead of enumerating every joint assignment, so a list of N
/// independently optional items never materializes its 2^N worlds. A member
/// that carries an unresolved reference still occupies a slot when present:
/// its contents are unknown, but whether it survives is not.
fn validate_item_cardinality(
    out: &mut Vec<Diagnostic>,
    m: &Arc<SemanticModel>,
    rid: &str,
    prop_path: &str,
    schema: &PropSchema,
    item_schema: Option<&PropSchema>,
    definitions: &HashMap<String, PropSchema>,
) {
    let unique_keys = unique_keys(schema, item_schema, definitions);
    for (container, outer_conditions) in outer_resolved_scenarios(m, rid, prop_path) {
        let Some(effective_conditions) = merged_scenario_filter(&outer_conditions) else {
            continue;
        };
        if !is_satisfiable(m, &effective_conditions) {
            continue;
        }
        match &container {
            ResolvedValue::List { items } => {
                let members = classify_members(items);
                validate_member_item_counts(out, m, rid, prop_path, schema, &members, &effective_conditions);
                if schema.unique_items == Some(true) {
                    validate_member_uniqueness(out, m, rid, prop_path, &members, &effective_conditions, None);
                }
                if let Some(keys) = &unique_keys {
                    validate_member_uniqueness(out, m, rid, prop_path, &members, &effective_conditions, Some(keys));
                }
            }
            ResolvedValue::Concrete { value } if let Some(array) = value.as_array() => {
                if let Some(keys) = &unique_keys {
                    let items: Vec<_> =
                        array.iter().map(|item| ResolvedValue::Concrete { value: item.clone().into() }).collect();
                    validate_member_uniqueness(
                        out,
                        m,
                        rid,
                        prop_path,
                        &classify_members(&items),
                        &effective_conditions,
                        Some(keys),
                    );
                }
                validate_item_cardinality_of_value(out, m, rid, prop_path, schema, value, &effective_conditions);
            }
            _ => {}
        }
    }
}

fn validate_member_item_counts(
    out: &mut Vec<Diagnostic>,
    m: &Arc<SemanticModel>,
    rid: &str,
    prop_path: &str,
    schema: &PropSchema,
    members: &[ContainerMember<'_>],
    outer_conditions: &HashMap<String, bool>,
) {
    for (bound, count, witness) in
        member_count_violations(m, members, outer_conditions, ItemCountBound::for_items(schema))
    {
        out.push(build_diagnostic_conditional(
            "F3032",
            &bound.violation_message(count),
            m,
            rid,
            prop_path,
            None,
            condition_map(&witness),
        ));
    }
}

fn member_count_violations(
    model: &Arc<SemanticModel>,
    members: &[ContainerMember<'_>],
    outer_conditions: &HashMap<String, bool>,
    bounds: impl Iterator<Item = ItemCountBound>,
) -> Vec<(ItemCountBound, u64, HashMap<String, bool>)> {
    let mut violations = Vec::new();
    let mut bounds = bounds.peekable();
    if bounds.peek().is_none() {
        return violations;
    }
    let Some(slots) = ItemSlots::from_members(members) else {
        model.record_budget_exhaustion(BudgetKind::SchemaScenarioAssignments);
        let always_present = members.iter().filter(|member| member.presence == MemberPresence::Always).count() as u64;
        for bound in bounds {
            if matches!(bound, ItemCountBound::Maximum(maximum) if always_present > maximum)
                && assignment_is_proven_satisfiable(model, outer_conditions)
            {
                violations.push((bound, always_present, outer_conditions.clone()));
            }
        }
        return violations;
    };
    for bound in bounds {
        match slots.find_violation(model, bound, outer_conditions) {
            WitnessSearch::Found((witness, count)) => violations.push((bound, count, witness)),
            WitnessSearch::NotFound => {}
            WitnessSearch::BudgetExhausted => model.record_budget_exhaustion(BudgetKind::SchemaScenarioMergeAttempts),
        }
    }
    violations
}

/// One schema bound on the number of list items that survive deployment.
#[derive(Clone, Copy)]
enum ItemCountBound {
    Maximum(u64),
    Minimum(u64),
}

impl ItemCountBound {
    fn for_items(schema: &PropSchema) -> impl Iterator<Item = Self> {
        [schema.max_items.map(Self::Maximum), schema.min_items.map(Self::Minimum)].into_iter().flatten()
    }

    fn for_properties(schema: &PropSchema) -> impl Iterator<Item = Self> {
        [schema.max_properties.map(Self::Maximum), schema.min_properties.map(Self::Minimum)].into_iter().flatten()
    }

    fn property_count_message(self, count: u64) -> String {
        match self {
            Self::Maximum(maximum) => format!("Object has {count} properties, maximum is {maximum}"),
            Self::Minimum(minimum) => format!("Object has {count} properties, minimum is {minimum}"),
        }
    }

    fn is_violated_by(self, count: u64) -> bool {
        self.is_reachable(count, 0)
    }

    /// Whether deciding the `undecided` members can still produce a violating
    /// count; a decision can only add an item.
    fn is_reachable(self, count: u64, undecided: u64) -> bool {
        match self {
            Self::Maximum(maximum) => count.saturating_add(undecided) > maximum,
            Self::Minimum(minimum) => count < minimum,
        }
    }

    /// A maximum is approached by keeping members and a minimum by removing them.
    fn prefers_present_members(self) -> bool {
        matches!(self, Self::Maximum(_))
    }

    fn violation_message(self, count: u64) -> String {
        match self {
            Self::Maximum(maximum) => format!("expected maximum item count: {maximum}, found: {count}"),
            Self::Minimum(minimum) => format!("expected minimum item count: {minimum}, found: {count}"),
        }
    }
}

/// Result of a bounded search for one deployment that violates a constraint.
enum WitnessSearch<W> {
    Found(W),
    NotFound,
    BudgetExhausted,
}

/// The items a list holds in every deployment, plus the decisions of the
/// members whose presence depends on conditions.
struct ItemSlots {
    always_present: u64,
    optional_members: Vec<MemberDecisions>,
}

impl ItemSlots {
    /// `None` when a member has more branches than one bounded search admits.
    fn from_members(members: &[ContainerMember<'_>]) -> Option<Self> {
        let mut slots = Self { always_present: 0, optional_members: Vec::new() };
        for member in members {
            match &member.presence {
                MemberPresence::Always => slots.always_present += 1,
                MemberPresence::Never => {}
                MemberPresence::When(literals) => {
                    slots.optional_members.push(MemberDecisions::from_presence_literals(literals));
                }
                MemberPresence::Complex => slots.optional_members.push(MemberDecisions::from_branches(member.value)?),
            }
        }
        Some(slots)
    }

    /// Backtracking search for one deployment extending `seed` whose item count
    /// violates `bound`. Every optional member is decided explicitly, so a
    /// witness fixes each member's presence and its count holds in every world
    /// that extends it. Every newly extended assignment is proven satisfiable
    /// before it is pushed, so each complete candidate inherits that proof. The
    /// decisions tried are capped by the schema witness merge budget.
    fn find_violation(
        &self,
        m: &Arc<SemanticModel>,
        bound: ItemCountBound,
        seed: &HashMap<String, bool>,
    ) -> WitnessSearch<(HashMap<String, bool>, u64)> {
        if !bound.is_reachable(self.always_present, self.optional_members.len() as u64)
            || !assignment_is_proven_satisfiable(m, seed)
        {
            return WitnessSearch::NotFound;
        }
        let mut frames = vec![DecisionFrame {
            assignment: seed.clone(),
            count: self.always_present,
            decided_members: 0,
            next_decision: 0,
        }];
        let mut merge_attempts = 0;
        while let Some(frame) = frames.last_mut() {
            let undecided = (self.optional_members.len() - frame.decided_members) as u64;
            if !bound.is_reachable(frame.count, undecided) {
                frames.pop();
                continue;
            }
            let Some(member) = self.optional_members.get(frame.decided_members) else {
                return WitnessSearch::Found((frame.assignment.clone(), frame.count));
            };
            let Some((literals, keeps_member)) = member.decision(bound, frame.next_decision) else {
                frames.pop();
                continue;
            };
            frame.next_decision += 1;
            if merge_attempts == MAX_GROUP_WITNESS_MERGE_ATTEMPTS {
                return WitnessSearch::BudgetExhausted;
            }
            merge_attempts += 1;
            let mut assignment = frame.assignment.clone();
            if !extend_assignment(&mut assignment, literals)
                || (assignment.len() > frame.assignment.len() && !assignment_is_proven_satisfiable(m, &assignment))
            {
                continue;
            }
            let child = DecisionFrame {
                assignment,
                count: frame.count + u64::from(keeps_member),
                decided_members: frame.decided_members + 1,
                next_decision: 0,
            };
            frames.push(child);
        }
        WitnessSearch::NotFound
    }
}

/// One partially decided deployment of the item count search.
struct DecisionFrame {
    assignment: HashMap<String, bool>,
    count: u64,
    decided_members: usize,
    next_decision: usize,
}

/// The literal conjunctions that decide one optional member: assuming any
/// `present` conjunction keeps the member, and assuming any `absent`
/// conjunction removes it.
struct MemberDecisions {
    present: Vec<Vec<(String, bool)>>,
    absent: Vec<Vec<(String, bool)>>,
}

impl MemberDecisions {
    /// A member present exactly when its literals hold is kept by assuming all
    /// of them and removed by negating any one of them.
    fn from_presence_literals(literals: &[(String, bool)]) -> Self {
        Self {
            present: vec![literals.to_vec()],
            absent: literals.iter().map(|(condition, holds)| vec![(condition.clone(), !holds)]).collect(),
        }
    }

    /// Decisions for a member whose presence has no single literal conjunction:
    /// the path literals of each outer branch, split by whether the branch
    /// resolves to `AWS::NoValue`. `None` when the member has more branches
    /// than one bounded search admits.
    fn from_branches(value: &ResolvedValue) -> Option<Self> {
        let mut decisions = Self { present: Vec::new(), absent: Vec::new() };
        decisions.collect_branches(value, &mut Vec::new()).then_some(decisions)
    }

    fn collect_branches(&mut self, value: &ResolvedValue, path: &mut Vec<(String, bool)>) -> bool {
        match value {
            ResolvedValue::Conditional { condition, if_true, if_false } => {
                if let Some(holds) = path.iter().find(|(name, _)| name == condition).map(|(_, holds)| *holds) {
                    return self.collect_branches(if holds { if_true } else { if_false }, path);
                }
                for (branch, holds) in [(if_true, true), (if_false, false)] {
                    path.push((condition.clone(), holds));
                    let within_limit = self.collect_branches(branch, path);
                    path.pop();
                    if !within_limit {
                        return false;
                    }
                }
                true
            }
            ResolvedValue::Enum { variants } => variants.iter().all(|variant| self.collect_branches(variant, path)),
            branch => {
                let branch_count = self.present.len() + self.absent.len();
                let decisions = if is_resolved_null(branch) { &mut self.absent } else { &mut self.present };
                if decisions.contains(path) {
                    return true;
                }
                if branch_count == MAX_GROUP_PROPERTY_SCENARIOS {
                    return false;
                }
                decisions.push(path.clone());
                true
            }
        }
    }

    /// The `index`th decision in the order that approaches `bound` soonest,
    /// with whether that decision keeps the member.
    fn decision(&self, bound: ItemCountBound, index: usize) -> Option<(&[(String, bool)], bool)> {
        let keeps_first = bound.prefers_present_members();
        let (first, second) = if keeps_first { (&self.present, &self.absent) } else { (&self.absent, &self.present) };
        match first.get(index) {
            Some(literals) => Some((literals.as_slice(), keeps_first)),
            None => second.get(index - first.len()).map(|literals| (literals.as_slice(), !keeps_first)),
        }
    }
}

/// Checks `uniqueItems` across the members' surviving value alternatives. Only
/// alternatives with equal values are compared, and a duplicate is reported
/// with a proven satisfiable world in which both members survive holding that
/// value. A member with more alternatives than one bounded expansion admits
/// records the curtailment instead of concluding from a partial view.
fn validate_member_uniqueness(
    out: &mut Vec<Diagnostic>,
    m: &Arc<SemanticModel>,
    rid: &str,
    prop_path: &str,
    members: &[ContainerMember<'_>],
    outer_conditions: &HashMap<String, bool>,
    keys: Option<&[UniqueKey<'_>]>,
) {
    if members.iter().filter(|member| member.presence != MemberPresence::Never).nth(1).is_none() {
        return;
    }
    let alternative_groups = equal_value_alternative_groups(m, rid, prop_path, members, outer_conditions, keys);
    if alternative_groups.was_incomplete {
        m.record_budget_exhaustion(BudgetKind::SchemaScenarioAssignments);
    }
    if alternative_groups.used_covering {
        m.record_budget_exhaustion(BudgetKind::ScenarioProductCovering);
    }
    match duplicate_member_witness(m, &alternative_groups.groups) {
        WitnessSearch::Found(witness) => out.push(build_diagnostic_conditional(
            if keys.is_some() { "F3002" } else { "F3037" },
            &keys.map_or_else(|| "Array items are not unique".to_string(), unique_keys_message),
            m,
            rid,
            prop_path,
            None,
            condition_map(&witness),
        )),
        WitnessSearch::NotFound => {}
        WitnessSearch::BudgetExhausted => m.record_budget_exhaustion(BudgetKind::SchemaScenarioMergeAttempts),
    }
}

/// Concrete alternatives grouped by equal value, plus whether any member could
/// not be enumerated exactly within the per-member bound.
struct EqualValueAlternativeGroups {
    groups: Vec<Vec<MemberAlternative>>,
    was_incomplete: bool,
    used_covering: bool,
}

/// One member's concrete surviving value under one condition assignment.
struct MemberAlternative {
    member_index: usize,
    conditions: HashMap<String, bool>,
}

/// Groups every member's concrete surviving alternatives under
/// `outer_conditions` by value, in first-appearance order, keeping one entry
/// per member, value and assignment. Each group lists a member's alternatives
/// contiguously and in member order. Members beyond the exact expansion bound
/// contribute their safe partial alternatives while marking the result incomplete.
fn equal_value_alternative_groups(
    m: &Arc<SemanticModel>,
    rid: &str,
    prop_path: &str,
    members: &[ContainerMember<'_>],
    outer_conditions: &HashMap<String, bool>,
    keys: Option<&[UniqueKey<'_>]>,
) -> EqualValueAlternativeGroups {
    let mut groups: HashMap<String, Vec<MemberAlternative>> = HashMap::new();
    let mut value_order = Vec::new();
    let mut was_incomplete = false;
    let mut used_covering = false;
    for (member_index, member) in members.iter().enumerate() {
        if member.presence == MemberPresence::Never {
            continue;
        }
        // Project the key tuple before expanding it: unrelated dynamic fields and
        // independently conditional siblings do not affect duplicate keys.
        let projected;
        let value = if let Some(keys) = keys {
            let Some(fields) =
                keys.iter().map(|key| resolved_value_at_path(member.value, key.name)).collect::<Option<Vec<_>>>()
            else {
                continue;
            };
            projected = ResolvedValue::List { items: fields };
            &projected
        } else {
            member.value
        };
        let (scenarios, member_was_curtailed, member_used_covering) =
            m.expand_resolved_value_scenarios(value, outer_conditions, MAX_GROUP_PROPERTY_SCENARIOS);
        was_incomplete |= member_was_curtailed || member_used_covering;
        used_covering |= member_used_covering;
        let mut seen = HashSet::new();
        for (value, conditions) in scenarios {
            let value_identity = if let Some(keys) = keys {
                let ResolvedValue::List { items } = &value else {
                    continue;
                };
                if items.len() != keys.len() {
                    continue;
                }
                let fields = keys.iter().zip(items).map(|(key, field)| {
                    let json = resolved_value_to_json(field);
                    if json.is_null() {
                        return None;
                    }
                    let path = format!("{prop_path}.{member_index}.{}", key.name);
                    if !json_contains_markers(&json) && !defer_value_constraints(m, rid, &path, &json, &conditions) {
                        return Some(serde_json::json!(["literal", key.canonical_value(&json)]));
                    }
                    match m.scenario_string_identity(rid, &path, &conditions, field)? {
                        ScenarioStringIdentity::Concrete(value) => {
                            Some(serde_json::json!(["literal", key.canonical_value(&value.into())]))
                        }
                        ScenarioStringIdentity::Expression(identity) => {
                            Some(serde_json::json!(["expression", identity]))
                        }
                    }
                });
                let Some(tuple) = fields.collect::<Option<Vec<_>>>() else {
                    continue;
                };
                serde_json::Value::Array(tuple).to_string()
            } else {
                if is_resolved_null(&value) || contains_dynamic_resolved(&value) {
                    continue;
                }
                canonical_json_key(&resolved_value_to_json(&value))
            };
            if !seen.insert((value_identity.clone(), canonical_assignment(&conditions))) {
                continue;
            }
            let alternative = MemberAlternative { member_index, conditions };
            match groups.entry(value_identity) {
                Entry::Occupied(mut group) => group.get_mut().push(alternative),
                Entry::Vacant(group) => {
                    value_order.push(group.key().clone());
                    group.insert(vec![alternative]);
                }
            }
        }
    }
    EqualValueAlternativeGroups {
        groups: value_order.iter().filter_map(|value_identity| groups.remove(value_identity)).collect(),
        was_incomplete,
        used_covering,
    }
}

/// Finds a proven satisfiable world in which two different members survive
/// with one value, charging every pairing tried to the schema witness merge
/// budget.
fn duplicate_member_witness(
    m: &Arc<SemanticModel>,
    groups: &[Vec<MemberAlternative>],
) -> WitnessSearch<HashMap<String, bool>> {
    let mut merge_attempts = 0;
    for group in groups {
        for (position, left) in group.iter().enumerate() {
            let later_members =
                group.iter().skip(position + 1).skip_while(|right| right.member_index == left.member_index);
            for right in later_members {
                if merge_attempts == MAX_GROUP_WITNESS_MERGE_ATTEMPTS {
                    return WitnessSearch::BudgetExhausted;
                }
                merge_attempts += 1;
                if let Some(witness) = try_merge_assignments(&left.conditions, &right.conditions)
                    && assignment_is_proven_satisfiable(m, &witness)
                {
                    return WitnessSearch::Found(witness);
                }
            }
        }
    }
    WitnessSearch::NotFound
}

/// A value identity independent of object key order: two JSON values share it
/// exactly when they are equal.
fn canonical_json_key(value: &serde_json::Value) -> String {
    key_ordered_json(value).to_string()
}

fn key_ordered_json(value: &serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Array(items) => serde_json::Value::Array(items.iter().map(key_ordered_json).collect()),
        serde_json::Value::Object(entries) => {
            let mut ordered: Vec<(&String, &serde_json::Value)> = entries.iter().collect();
            ordered.sort_unstable_by_key(|(name, _)| *name);
            serde_json::Value::Object(
                ordered.into_iter().map(|(name, entry)| (name.clone(), key_ordered_json(entry))).collect(),
            )
        }
        // JSON Schema compares numbers mathematically, so integral floating-point
        // spellings share one key with their integer spelling; this also merges
        // negative and positive zero.
        serde_json::Value::Number(number) if number.is_f64() => match number.as_f64() {
            Some(value) if value.fract() == 0.0 && value >= 0.0 && value < u64::MAX as f64 => {
                serde_json::Value::from(value as u64)
            }
            Some(value) if value.fract() == 0.0 && value >= i64::MIN as f64 && value < 0.0 => {
                serde_json::Value::from(value as i64)
            }
            _ => value.clone(),
        },
        scalar => scalar.clone(),
    }
}

struct UniqueKey<'a> {
    name: &'a str,
    field_type: Option<String>,
}

impl UniqueKey<'_> {
    fn canonical_value(&self, value: &serde_json::Value) -> serde_json::Value {
        if let Some(expected) = &self.field_type
            && let CoerceResult::Coerced(coerced, _) = coerce_value(value, expected)
        {
            return key_ordered_json(&coerced);
        }
        key_ordered_json(value)
    }
}

fn unique_keys<'a>(
    schema: &'a PropSchema,
    items: Option<&PropSchema>,
    definitions: &HashMap<String, PropSchema>,
) -> Option<Vec<UniqueKey<'a>>> {
    let names = schema.member_constraints.unique_keys.as_deref().filter(|keys| !keys.is_empty())?;
    let item_schema = items.map(|items| items.resolve(definitions));
    let field_type = |key: &str| {
        let field = item_schema.as_ref()?.properties.get(key)?.resolve(definitions);
        let mut types = field.prop_type.as_ref()?.names().filter(|name| *name != "null");
        let name = types.next()?;
        types.next().is_none().then(|| name.to_string())
    };
    Some(names.iter().map(|name| UniqueKey { name, field_type: field_type(name) }).collect())
}

fn unique_keys_message(keys: &[UniqueKey<'_>]) -> String {
    let names = keys.iter().map(|key| format!("'{}'", key.name)).collect::<Vec<_>>().join(", ");
    format!("Array items are not unique for keys [{names}]")
}

fn duplicate_key_values(items: &[serde_json::Value], keys: &[UniqueKey<'_>]) -> bool {
    let mut seen = HashSet::new();
    items.iter().any(|item| {
        let fields = keys.iter().map(|key| {
            item.get(key.name)
                .filter(|value| !value.is_null() && !json_contains_markers(value))
                .map(|value| key.canonical_value(value))
        });
        fields.collect::<Option<Vec<_>>>().is_some_and(|tuple| !seen.insert(tuple))
    })
}

fn validate_item_cardinality_of_value(
    out: &mut Vec<Diagnostic>,
    m: &Arc<SemanticModel>,
    rid: &str,
    prop_path: &str,
    schema: &PropSchema,
    value: &serde_json::Value,
    conditions: &HashMap<String, bool>,
) {
    let Some(items) = value.as_array() else {
        return;
    };
    // A null element is an `AWS::NoValue` that CloudFormation removes from the
    // list at deploy time, so it is not a real member.
    let surviving: Vec<&serde_json::Value> = items.iter().filter(|item| !item.is_null()).collect();
    let count = surviving.len() as u64;
    for bound in ItemCountBound::for_items(schema) {
        if bound.is_violated_by(count) {
            out.push(build_diagnostic_conditional(
                "F3032",
                &bound.violation_message(count),
                m,
                rid,
                prop_path,
                None,
                condition_map(conditions),
            ));
        }
    }
    if schema.unique_items == Some(true) {
        let mut seen = HashSet::new();
        for item in surviving {
            if !seen.insert(canonical_json_key(item)) {
                out.push(build_diagnostic_conditional(
                    "F3037",
                    "Array items are not unique",
                    m,
                    rid,
                    prop_path,
                    None,
                    condition_map(conditions),
                ));
                break;
            }
        }
    }
}

fn validate_array_item_constraints(
    out: &mut Vec<Diagnostic>,
    m: &Arc<SemanticModel>,
    rid: &str,
    array_path: &str,
    item_schema: &PropSchema,
) {
    let arr = match m.resolve_deep(rid, array_path).or_else(|| m.resolve(rid, array_path).cloned()) {
        Some(ResolvedValue::List { items }) => items,
        Some(ResolvedValue::Concrete { value: v }) => match v.into_inner() {
            serde_json::Value::Array(items) => {
                items.into_iter().map(|i| ResolvedValue::Concrete { value: i.into() }).collect()
            }
            _ => return,
        },
        _ => return,
    };
    for (idx, item) in arr.iter().enumerate() {
        let keys: Vec<String> = match item {
            ResolvedValue::Map { entries } => entries.iter().map(|e| e.key.clone()).collect(),
            ResolvedValue::Concrete { value: v } if v.is_object() => v.as_object().unwrap().keys().cloned().collect(),
            _ => continue,
        };
        let item_path = format!("{}.{}", array_path, idx);
        for (trigger, excluded) in &item_schema.dependent_excluded {
            if keys.iter().any(|k| k == trigger) {
                for dep in excluded {
                    if keys.iter().any(|k| k == dep) {
                        out.push(build_diagnostic(
                            "F3020",
                            &format!("'{}' should not be included with '{}'", dep, trigger),
                            m,
                            rid,
                            &format!("{}.{}", item_path, dep),
                            None,
                        ));
                    }
                }
            }
        }
        for (trigger, deps) in &item_schema.dependent_required {
            if keys.iter().any(|k| k == trigger) {
                for dep in deps {
                    if !keys.iter().any(|k| k == dep) {
                        out.push(build_diagnostic(
                            "F3021",
                            &format!("'{}' is a dependency of '{}'", dep, trigger),
                            m,
                            rid,
                            &item_path,
                            Some(&format!("Add '{}' when '{}' is specified", dep, trigger)),
                        ));
                    }
                }
            }
        }
    }
}

fn type_matches(val: &serde_json::Value, pt: &PropType) -> bool {
    match pt {
        PropType::Single(s) => single_type(val, s),
        PropType::Multi(types) => types.iter().any(|t| single_type(val, t)),
    }
}

fn single_type(val: &serde_json::Value, expected: &str) -> bool {
    match expected {
        "string" => val.is_string(),
        "integer" => {
            val.is_i64() || val.is_u64() || (val.is_f64() && val.as_f64().map(|f| f.fract() == 0.0).unwrap_or(false))
        }
        "number" | "double" | "float" => val.is_number(),
        "boolean" => val.is_boolean(),
        "array" => val.is_array(),
        "object" => val.is_object(),
        "null" => val.is_null(),
        _ => true,
    }
}

fn enum_matches(val: &serde_json::Value, allowed: &[serde_json::Value]) -> bool {
    allowed.iter().any(|a| scalar_eq(a, val))
}

/// Like [`enum_matches`] but string values match regardless of casing;
/// non-string values fall back to exact scalar comparison.
fn enum_matches_case_insensitive(val: &serde_json::Value, allowed: &[serde_json::Value]) -> bool {
    allowed.iter().any(|a| match (a.as_str(), val.as_str()) {
        (Some(allowed_str), Some(val_str)) => allowed_str.eq_ignore_ascii_case(val_str),
        _ => scalar_eq(a, val),
    })
}

fn check_required_not_null(out: &mut Vec<Diagnostic>, m: &Arc<SemanticModel>, rid: &str, base: &str, req: &str) {
    let message = format!("'{req}' is a required property");
    let suggested_fix = format!("Add the required property '{req}'");
    validate_required_property_scenarios(out, m, rid, base, req, "F3003", &message, &suggested_fix);
}

#[allow(clippy::too_many_arguments)]
fn validate_required_property_scenarios(
    out: &mut Vec<Diagnostic>,
    m: &Arc<SemanticModel>,
    rid: &str,
    base_path: &str,
    property_name: &str,
    rule_id: &str,
    message: &str,
    suggested_fix: &str,
) {
    let property_path = format!("{base_path}.{property_name}");
    for (value, conditions) in &outer_resolved_scenarios(m, rid, &property_path) {
        if !is_satisfiable(m, conditions) || !scenario_consistent_with_filter(m, conditions) {
            continue;
        }
        if matches!(value, ResolvedValue::Concrete { value } if value.is_null()) {
            let Some(world) = merged_scenario_filter(conditions) else {
                continue;
            };
            out.push(build_diagnostic_conditional(
                rule_id,
                message,
                m,
                rid,
                base_path,
                Some(suggested_fix),
                condition_map(&world),
            ));
        }
    }
}

fn validate_nested_required_properties(
    out: &mut Vec<Diagnostic>,
    m: &Arc<SemanticModel>,
    rid: &str,
    base_path: &str,
    required: &[String],
) {
    for required_property in required {
        for (parent, parent_conditions) in outer_resolved_scenarios(m, rid, base_path) {
            if !is_satisfiable(m, &parent_conditions)
                || !scenario_consistent_with_filter(m, &parent_conditions)
                || is_resolved_null(&parent)
            {
                continue;
            }
            let child = match &parent {
                ResolvedValue::Map { entries } => {
                    entries.iter().find(|entry| entry.key == *required_property).map(|entry| entry.value.clone())
                }
                ResolvedValue::Concrete { value } => {
                    let Some(properties) = value.as_object() else {
                        continue;
                    };
                    properties
                        .get(required_property)
                        .cloned()
                        .map(|value| ResolvedValue::Concrete { value: value.into() })
                }
                _ => continue,
            };
            let Some(child) = child else {
                out.push(build_diagnostic_conditional(
                    "F3003",
                    &format!("'{}' is a required property", required_property),
                    m,
                    rid,
                    base_path,
                    Some(&format!("Add the required property '{}'", required_property)),
                    condition_map(&parent_conditions),
                ));
                continue;
            };
            let mut child_scenarios = Vec::new();
            collect_outer_resolved_scenarios(&child, &parent_conditions, &mut child_scenarios);
            for (value, conditions) in child_scenarios {
                if is_satisfiable(m, &conditions)
                    && scenario_consistent_with_filter(m, &conditions)
                    && is_resolved_null(&value)
                {
                    out.push(build_diagnostic_conditional(
                        "F3003",
                        &format!("'{}' is a required property", required_property),
                        m,
                        rid,
                        base_path,
                        Some(&format!("Add the required property '{}'", required_property)),
                        condition_map(&conditions),
                    ));
                }
            }
        }
    }
}

fn collect_keys_deep(m: &Arc<SemanticModel>, rid: &str, path: &str) -> Vec<String> {
    let mut keys = HashSet::new();
    match m.resolve_deep(rid, path).or_else(|| m.resolve(rid, path).cloned()) {
        Some(ResolvedValue::Map { entries }) => {
            if entries.len() == 1 && is_intrinsic_key(&entries[0].key) {
                return Vec::new();
            }
            for entry in &entries {
                keys.insert(entry.key.clone());
            }
        }
        Some(ResolvedValue::Concrete { value }) if is_unresolved_intrinsic(&value) => return Vec::new(),
        Some(ResolvedValue::Concrete { value }) if value.is_object() => {
            if let Some(properties) = value.as_object() {
                for property in properties.keys() {
                    keys.insert(property.clone());
                }
            }
        }
        _ => {}
    }
    if keys.is_empty() {
        for (value, conditions) in &m.resolve_scenarios_json(rid, path) {
            if !is_satisfiable(m, conditions) || value.is_null() || is_unresolved_intrinsic(value) {
                continue;
            }
            if let Some(properties) = value.as_object() {
                for property in properties.keys() {
                    keys.insert(property.clone());
                }
            }
        }
    }
    keys.into_iter().collect()
}

fn is_satisfiable(m: &Arc<SemanticModel>, conds: &HashMap<String, bool>) -> bool {
    if conds.is_empty() {
        return true;
    }
    assignment_uses_only_defined_conditions(m, conds)
        && m.conditions.is_satisfiable(&conds.iter().map(|(k, v)| (k.clone(), *v)).collect::<Vec<_>>())
}

fn condition_map(conds: &HashMap<String, bool>) -> Option<HashMap<String, bool>> {
    if conds.is_empty() { None } else { Some(conds.clone()) }
}

fn find_similar<'a>(key: &str, known: &HashSet<&'a str>) -> Option<&'a str> {
    let kl = key.to_lowercase();
    known
        .iter()
        .find(|k| {
            let l = k.to_lowercase();
            let max = kl.len().max(l.len());
            if max == 0 {
                return true;
            }
            let d = levenshtein_distance(&kl, &l);
            1.0 - (d as f64 / max as f64) > 0.8
        })
        .copied()
}

fn levenshtein_distance(a: &str, b: &str) -> usize {
    let (a, b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    let mut dp = vec![vec![0usize; b.len() + 1]; a.len() + 1];
    for (i, row) in dp.iter_mut().enumerate() {
        row[0] = i;
    }
    for (j, cell) in dp[0].iter_mut().enumerate() {
        *cell = j;
    }
    for i in 1..=a.len() {
        for j in 1..=b.len() {
            let c = if a[i - 1] == b[j - 1] { 0 } else { 1 };
            dp[i][j] = (dp[i - 1][j] + 1).min(dp[i][j - 1] + 1).min(dp[i - 1][j - 1] + c);
        }
    }
    dp[a.len()][b.len()]
}

fn format_value(val: &serde_json::Value) -> String {
    render_value(val)
}

fn format_allowed_values(values: &[serde_json::Value]) -> String {
    render_value_list(values)
}

fn condition_nested_required_state(
    model: &Arc<SemanticModel>,
    resource_id: &str,
    property_path: &str,
    schema: &PropSchema,
) -> ConditionMatchState {
    let requires_object = schema.prop_type.as_ref().is_some_and(|property_type| {
        let names: Vec<&str> = property_type.names().collect();
        names == ["object"]
    });
    if schema.required.is_empty() && !requires_object {
        return ConditionMatchState::ProvenTrue;
    }

    let concrete_states: Vec<ConditionMatchState> = model
        .resolve_scenarios_json(resource_id, property_path)
        .into_iter()
        .filter(|(_, conditions)| {
            is_satisfiable(model, conditions) && scenario_consistent_with_filter(model, conditions)
        })
        .map(|(value, _)| {
            if is_unresolved_intrinsic(&value) {
                return ConditionMatchState::Unknown;
            }
            match value.as_object() {
                Some(properties)
                    if schema
                        .required
                        .iter()
                        .all(|name| properties.get(name).is_some_and(|property_value| !property_value.is_null())) =>
                {
                    ConditionMatchState::ProvenTrue
                }
                Some(_) => ConditionMatchState::ProvenFalse,
                None if requires_object => ConditionMatchState::ProvenFalse,
                None => ConditionMatchState::ProvenTrue,
            }
        })
        .collect();
    if !concrete_states.is_empty() {
        return ConditionMatchState::alternatives(concrete_states);
    }

    let key_states: Vec<ConditionMatchState> = object_key_scenarios(model, resource_id, property_path)
        .into_iter()
        .filter(|(_, conditions)| scenario_consistent_with_filter(model, conditions))
        .map(|(keys, _)| {
            if schema.required.iter().all(|name| keys.contains(name)) {
                ConditionMatchState::ProvenTrue
            } else {
                ConditionMatchState::ProvenFalse
            }
        })
        .collect();
    if key_states.is_empty() { ConditionMatchState::Unknown } else { ConditionMatchState::alternatives(key_states) }
}

#[cfg(test)]
fn condition_match_state(
    condition: &ConditionSchema,
    actual_keys: &[String],
    model: &Arc<SemanticModel>,
    resource_id: &str,
    definitions: &HashMap<String, PropSchema>,
) -> ConditionMatchState {
    condition_match_state_at(condition, actual_keys, model, resource_id, definitions, KEY_PROPERTIES)
}

fn condition_match_state_at(
    condition: &ConditionSchema,
    actual_keys: &[String],
    model: &Arc<SemanticModel>,
    resource_id: &str,
    definitions: &HashMap<String, PropSchema>,
    base_path: &str,
) -> ConditionMatchState {
    let mut states = Vec::new();
    if let Some(constant) = condition.constant {
        states.push(if constant { ConditionMatchState::ProvenTrue } else { ConditionMatchState::ProvenFalse });
    }
    if let Some(value_schema) = &condition.value_schema {
        let scenarios = schema_value_scenarios_json_shared(model, resource_id, base_path);
        let reachable_states = scenarios
            .iter()
            .filter(|(_, conditions)| {
                is_satisfiable(model, conditions) && scenario_consistent_with_filter(model, conditions)
            })
            .map(|(value, _)| schema_value_match_state(value, value_schema, definitions, 0));
        states.push(ConditionMatchState::alternatives(reachable_states));
    }
    states.push(ConditionMatchState::all(condition.all_of.iter().map(|sub_condition| {
        condition_match_state_at(sub_condition, actual_keys, model, resource_id, definitions, base_path)
    })));
    if !condition.any_of.is_empty() {
        states.push(ConditionMatchState::any(condition.any_of.iter().map(|sub_condition| {
            condition_match_state_at(sub_condition, actual_keys, model, resource_id, definitions, base_path)
        })));
    }
    if !condition.one_of.is_empty() {
        states.push(ConditionMatchState::exactly_one(condition.one_of.iter().map(|sub_condition| {
            condition_match_state_at(sub_condition, actual_keys, model, resource_id, definitions, base_path)
        })));
    }
    if let Some(negated) = &condition.not {
        states
            .push(condition_match_state_at(negated, actual_keys, model, resource_id, definitions, base_path).negate());
    }

    if let Some(required_type) = &condition.prop_type
        && !required_type.names().any(|name| name == "object")
    {
        states.push(ConditionMatchState::ProvenFalse);
    }
    if condition.required.iter().any(|property_name| {
        !actual_keys.iter().any(|key| key == property_name)
            || !property_present_under(model, resource_id, base_path, property_name, &HashMap::new())
    }) {
        states.push(ConditionMatchState::ProvenFalse);
    }
    if condition.absent.iter().any(|property_name| {
        actual_keys.iter().any(|key| key == property_name)
            && property_present_under(model, resource_id, base_path, property_name, &HashMap::new())
    }) {
        states.push(ConditionMatchState::ProvenFalse);
    }

    for (property_name, property_schema) in &condition.properties {
        let property_is_present = actual_keys.iter().any(|key| key == property_name)
            && property_present_under(model, resource_id, base_path, property_name, &HashMap::new());
        if !property_is_present {
            continue;
        }
        let resolved_schema = property_schema.resolve(definitions);
        let property_path = format!("{base_path}.{property_name}");
        states.push(condition_nested_required_state(model, resource_id, &property_path, &resolved_schema));
        if !condition_property_requires_concrete_value(&resolved_schema) {
            continue;
        }
        // A parameter-valued member still contributes a key. Keep unresolved
        // members in the value so the matcher can decide structural constraints.
        let scenarios = model.resolve_scenarios_shared(resource_id, &property_path);
        let reachable_states = scenarios
            .iter()
            .filter(|(_, conditions)| {
                is_satisfiable(model, conditions) && scenario_consistent_with_filter(model, conditions)
            })
            .map(|(value, _)| {
                schema_value_match_state(&resolved_value_to_json(value), &resolved_schema, definitions, 0)
            });
        states.push(ConditionMatchState::alternatives(reachable_states));
    }

    ConditionMatchState::all(states)
}

/// Task 2: Validate type compatibility when a property's value is a Ref, GetAtt, or TypedDynamic.
/// Called as fallback when resolve_scenarios_json returns empty (it filters out References).
fn validate_reference_type(
    out: &mut Vec<Diagnostic>,
    store: &CompiledSchemaStore,
    m: &Arc<SemanticModel>,
    rid: &str,
    prop_path: &str,
    schema: &PropSchema,
) {
    let Some(ref expected_type) = schema.prop_type else {
        return;
    };
    let raw = m.resolve(rid, prop_path).cloned().or_else(|| m.resolve_deep(rid, prop_path));
    let Some(raw) = raw else { return };

    match &raw {
        ResolvedValue::Reference { target, kind } => {
            let target_type = m.resources.get(target.as_str()).map(|r| r.resource_type.as_str());
            let Some(target_rtype) = target_type else {
                return;
            };

            let source_type = match kind {
                RefKind::Ref => store.ref_types().ref_type_for(target_rtype),
                RefKind::GetAtt { attr } => store.ref_types().getatt_type_for(target_rtype, attr),
                _ => None,
            };
            let Some(source) = source_type else { return };

            if !types_compatible(source, expected_type) {
                let ref_desc = match kind {
                    RefKind::Ref => format!("Ref to '{}'", target),
                    RefKind::GetAtt { attr: a } => {
                        format!("GetAtt {}.{}", target, a)
                    }
                    _ => return,
                };
                let mut diagnostic = build_diagnostic(
                    "F3012",
                    &format!(
                        "{} ({}) returns '{}', but property expects '{}'",
                        ref_desc,
                        target_rtype,
                        source,
                        expected_type.primary().unwrap_or("unknown")
                    ),
                    m,
                    rid,
                    prop_path,
                    None,
                );
                if let Some(intrinsic_name) = m.authored_intrinsic_name_at(rid, prop_path) {
                    diagnostic.location = Some(m.resource_span(rid, &format!("{prop_path}.{intrinsic_name}")));
                }
                out.push(diagnostic);
            }
        }
        ResolvedValue::TypedDynamic { reason: _name, param_type } => {
            let source = cfn_param_type_to_schema_type(param_type);
            if !types_compatible(source, expected_type) {
                let expected = expected_type.primary().unwrap_or("unknown");
                // Parameters are coerced at deploy time - warn rather than error
                out.push(build_diagnostic(
                    "W9003",
                    &format!("Parameter type '{}' may not be compatible with expected type '{}'", param_type, expected),
                    m,
                    rid,
                    prop_path,
                    None,
                ));
            }
        }
        _ => {}
    }
}

fn cfn_param_type_to_schema_type(param_type: &str) -> &str {
    match param_type {
        PARAM_TYPE_NUMBER => "number",
        PARAM_TYPE_STRING => "string",
        PARAM_TYPE_COMMA_DELIMITED_LIST => "array",
        t if t.starts_with("List<") => "array",
        t if t.starts_with("AWS::SSM::Parameter::") => "string",
        _ => "string",
    }
}

fn types_compatible(source: &str, expected: &PropType) -> bool {
    match expected {
        PropType::Single(e) => single_type_compatible(source, e),
        PropType::Multi(types) => types.iter().any(|e| single_type_compatible(source, e)),
    }
}

fn single_type_compatible(source: &str, expected: &str) -> bool {
    match (source, expected) {
        (s, e) if s == e => true,
        ("integer", "number") | ("number", "integer") => true,
        ("string", "number") | ("string", "integer") => true, // CFN coerces string→number
        ("number", "string") | ("integer", "string") | ("boolean", "string") => true, // CFN coerces to string
        (_, "null") => true,
        _ => false,
    }
}

const EC2_IMAGE_ID_FORMAT: &str = "AWS::EC2::Image.Id";
const EC2_INSTANCE_RESOURCE_TYPE: &str = "AWS::EC2::Instance";
const EC2_INSTANCE_IMAGE_ID_PATH: &str = "Properties.ImageId";
const EC2_LAUNCH_TEMPLATE_RESOURCE_TYPE: &str = "AWS::EC2::LaunchTemplate";
const LAMBDA_FUNCTION_ARN_PATTERN: &str =
    r"^arn:aws[a-zA-Z-]*:lambda:[a-z0-9-]+:\d{12}:function:[A-Za-z0-9_-]{1,64}(?::(?:[A-Za-z0-9_-]+|\$LATEST))?$";
const EC2_LAUNCH_TEMPLATE_IMAGE_ID_PATH: &str = "Properties.LaunchTemplateData.ImageId";
const EC2_SSM_IMAGE_ALIAS_PREFIX: &str = "resolve:ssm:";

/// Compiles the fixed format-pattern tables now, so a validator pays for them
/// at construction rather than on its first template. Per-schema patterns stay
/// cached on first use because compiling every bundled pattern up front would
/// cost more than most one-off validations.
pub(crate) fn prewarm_statics() {
    LazyLock::force(&FORMAT_PATTERNS);
    LazyLock::force(&BRANCH_FORMAT_PATTERNS);
}

static FORMAT_PATTERNS: LazyLock<HashMap<&'static str, Arc<CompiledPattern>>> = LazyLock::new(|| {
    let sources: [(&str, &str); 16] = [
        ("AWS::EC2::VPC.Id", r"^vpc-[a-f0-9]{8,17}$"),
        ("AWS::EC2::Subnet.Id", r"^subnet-[a-f0-9]{8,17}$"),
        ("AWS::EC2::SecurityGroup.Id", r"^sg-[a-f0-9]{8,17}$"),
        (EC2_IMAGE_ID_FORMAT, r"^ami-([0-9a-z]{8}|[0-9a-z]{17})$"),
        ("AWS::IAM::Role.Arn", IAM_ROLE_ARN_PATTERN),
        ("AWS::SNS::Topic.Arn", r"^arn:aws[a-zA-Z-]*:sns:[a-z0-9-]+:\d{12}:[A-Za-z0-9_.-]{1,256}$"),
        ("AWS::Lambda::Function.Arn", LAMBDA_FUNCTION_ARN_PATTERN),
        ("AWS::IAM::Role.Name", IAM_ROLE_NAME_PATTERN),
        ("AWS::Logs::LogGroup.Name", r"^[\.\-_/#A-Za-z0-9]{1,512}$"),
        ("AWS::EC2::SecurityGroup.Name", SECURITY_GROUP_NAME_PATTERN),
        ("AWS::EC2::KeyPair.KeyName", r"^[\x20-\x7E]{1,255}$"),
        ("AWS::EC2::AvailabilityZone.Name", r"^[a-z]{2}(-gov|-iso[a-z]*)?-[a-z]+-\d[a-z]$"),
        ("AWS::Route53::HostedZone.Id", r"^Z[A-Z0-9]{1,32}$"),
        ("AWS::EC2::Volume.Id", r"^vol-[a-f0-9]{8,17}$"),
        ("AWS::EC2::NetworkInterface.Id", r"^eni-[a-f0-9]{8,17}$"),
        ("AWS::SSM::Parameter.Name", r"^[a-zA-Z0-9_./-]{1,2048}$"),
    ];
    sources.into_iter().filter_map(|(fmt, pat)| compile_pattern(pat).map(|re| (fmt, re))).collect()
});

/// Additional format patterns used for composition branch discrimination.
/// These cover formats observed in upstream schemas that appear inside
/// anyOf/oneOf branches (e.g. KMS key identifiers, network CIDRs).
/// Formats already in `FORMAT_PATTERNS` are reused from there.
static BRANCH_FORMAT_PATTERNS: LazyLock<HashMap<&'static str, Arc<CompiledPattern>>> = LazyLock::new(|| {
    let sources: &[(&str, &str)] = &[
        // KMS key ARN: arn:partition:kms:region:account:key/<key-id>, where the
        // key ID is a UUID or a multi-Region `mrk-` + 32 hex digits. An alias ARN
        // (arn:...:alias/<name>) identifies a key just as a key ARN does, and
        // key-identifier properties whose composition carries this format accept
        // alias ARNs, so the ARN branch admits both suffix forms.
        (
            "AWS::KMS::Key.Arn",
            r"^arn:aws[a-zA-Z-]*:kms:[a-z0-9-]+:\d{12}:(key/(mrk-[a-f0-9]{32}|[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12})|alias/[a-zA-Z0-9:/_-]{1,250})$",
        ),
        // KMS key ID: standard UUID, multi-Region `mrk-` + 32 hex digits (no
        // dashes), or an alias name - the scalar identifiers KMS accepts for a key
        (
            "AWS::KMS::Key.Id",
            r"^(mrk-[a-f0-9]{32}|[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}|alias/[a-zA-Z0-9:/_-]{1,250})$",
        ),
        // KMS alias name: alias/<name>, at most 256 chars including the prefix
        ("AWS::KMS::Alias.AliasName", r"^alias/[a-zA-Z0-9:/_-]{1,250}$"),
        ("AWS::SQS::Queue.Arn", r"^arn:aws[a-zA-Z-]*:sqs:[a-z0-9-]+:\d{12}:[A-Za-z0-9_.-]{1,80}$"),
        ("AWS::Lambda::Function.Arn", LAMBDA_FUNCTION_ARN_PATTERN),
        // Security group name
        ("AWS::EC2::SecurityGroup.Name", SECURITY_GROUP_NAME_PATTERN),
        // IPv4 CIDR notation
        ("ipv4-network", r"^(\d{1,3}\.){3}\d{1,3}/\d{1,2}$"),
        // IPv6 CIDR notation (simplified - accepts valid hex groups with prefix length)
        ("ipv6-network", r"^[0-9a-fA-F:]+/\d{1,3}$"),
        // ISO 8601 date-time
        ("date-time", r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(:\d{2})?(\.\d+)?(Z|[+-]\d{2}:?\d{2})?$"),
        // Timestamp (same as date-time for validation purposes)
        ("timestamp", r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(:\d{2})?(\.\d+)?(Z|[+-]\d{2}:?\d{2})?$"),
    ];
    sources.iter().filter_map(|(fmt, pat)| compile_pattern(pat).map(|re| (*fmt, re))).collect()
});

/// Returns true when a string value matches the given format constraint for
/// branch discrimination in `schema_value_matches`. Reuses `FORMAT_PATTERNS`
/// for known diagnostic formats, falls back to `BRANCH_FORMAT_PATTERNS` for
/// composition-specific formats. Unknown formats are treated as annotations
/// (conservative true - no mismatch).
///
/// List-level formats (e.g. `.Ids`, `.Names`) are handled by matching each
/// element against the singular form when the value is a scalar string.
fn format_value_matches(value: &str, format: &str) -> bool {
    // Try the main diagnostic format patterns first
    if let Some(re) = FORMAT_PATTERNS.get(format) {
        return re.is_match(value);
    }
    // Try the branch-discrimination patterns
    if let Some(re) = BRANCH_FORMAT_PATTERNS.get(format) {
        return re.is_match(value);
    }
    // List-level formats: validate individual items against the singular form
    match format {
        "AWS::EC2::SecurityGroup.Ids" => {
            FORMAT_PATTERNS.get("AWS::EC2::SecurityGroup.Id").is_none_or(|re| re.is_match(value))
        }
        "AWS::EC2::SecurityGroup.Names" => {
            FORMAT_PATTERNS.get("AWS::EC2::SecurityGroup.Name").is_none_or(|re| re.is_match(value))
        }
        // json format: value must be syntactically valid JSON
        "json" => serde_json::from_str::<serde_json::Value>(value).is_ok(),
        // Unknown formats are annotations - conservative true
        _ => true,
    }
}

fn sns_kms_identifier_is_runtime_validated(model: &SemanticModel, resource_id: &str, property_path: &str) -> bool {
    property_path == "Properties.KmsMasterKeyId"
        && model.resource(resource_id).is_some_and(|resource| resource.resource_type == "AWS::SNS::Topic")
}

fn ec2_resolves_ssm_image_alias(
    model: &SemanticModel,
    resource_id: &str,
    property_path: &str,
    format: &str,
    value: &str,
) -> bool {
    format == EC2_IMAGE_ID_FORMAT
        && value.starts_with(EC2_SSM_IMAGE_ALIAS_PREFIX)
        && model.resource(resource_id).is_some_and(|resource| {
            (resource.resource_type == EC2_INSTANCE_RESOURCE_TYPE && property_path == EC2_INSTANCE_IMAGE_ID_PATH)
                || (resource.resource_type == EC2_LAUNCH_TEMPLATE_RESOURCE_TYPE
                    && property_path == EC2_LAUNCH_TEMPLATE_IMAGE_ID_PATH)
        })
}

/// Validates property-level composition (anyOf/oneOf/allOf/if_then_else) when
/// the property value is a scalar (no nested object keys). Uses
/// `schema_value_matches` to test each concrete satisfiable scenario against
/// the composition branches, emitting F3017/F3018 diagnostics with condition
/// scenarios. Dynamic/unresolved values are treated conservatively (no false
/// positives).
fn validate_prop_composition<'a>(
    out: &mut Vec<Diagnostic>,
    m: &Arc<SemanticModel>,
    rid: &str,
    resource_type: &str,
    prop_path: &str,
    schema: &PropSchema,
    defs: &HashMap<String, PropSchema>,
    scenarios: impl Iterator<Item = &'a (serde_json::Value, HashMap<String, bool>)> + Clone,
) {
    // allOf: every branch must match for every satisfiable scenario
    for branch in &schema.all_of {
        // An unconditional uniqueKeys conjunct applies directly to the array even
        // when unrelated fields of its members cannot be fully resolved.
        let remaining;
        let constraint = if branch.member_constraints.unique_keys.is_some() {
            let first_diagnostic = out.len();
            validate_item_cardinality(
                out,
                m,
                rid,
                prop_path,
                branch,
                branch.items.as_deref().or(schema.items.as_deref()),
                defs,
            );
            apply_diagnostic_rule(out, first_diagnostic, branch.diagnostic_rule.as_deref());
            remaining = {
                let mut schema = branch.clone();
                schema.member_constraints.make_mut().unique_keys = None;
                schema
            };
            if !remaining.constrains_value() {
                continue;
            }
            &remaining
        } else {
            branch
        };
        for (val, conds) in scenarios.clone() {
            if !is_satisfiable(m, conds) || val.is_null() || defer_value_constraints(m, rid, prop_path, val, conds) {
                continue;
            }
            if !schema_value_matches(val, constraint, defs, 0) {
                let first_diagnostic = out.len();
                out.push(build_diagnostic_conditional(
                    "F3017",
                    "Value does not satisfy allOf constraint",
                    m,
                    rid,
                    prop_path,
                    None,
                    condition_map(conds),
                ));
                apply_diagnostic_rule(out, first_diagnostic, branch.diagnostic_rule.as_deref());
                break;
            }
        }
    }

    // anyOf: at least one branch must match for each satisfiable scenario
    if !schema.any_of.is_empty() && !sns_kms_identifier_is_runtime_validated(m, rid, prop_path) {
        for (val, conds) in scenarios.clone() {
            if !is_satisfiable(m, conds) || val.is_null() || defer_value_constraints(m, rid, prop_path, val, conds) {
                continue;
            }
            let evaluations = evaluate_value_composition_branches(val, &schema.any_of, defs, prop_path);
            if evaluations.iter().all(|evaluation| evaluation.state == ConditionMatchState::ProvenFalse) {
                out.push(build_composition_diagnostic(
                    "F3017",
                    CompositionKind::AnyOf,
                    &evaluations,
                    m,
                    rid,
                    prop_path,
                    None,
                    Some(val),
                    condition_map(conds),
                ));
                validate_failed_any_of_formats(out, m, rid, prop_path, schema, defs, val, conds);
            }
        }
    }

    // oneOf: exactly one branch must match for each satisfiable scenario
    if !schema.one_of.is_empty() {
        for (val, conds) in scenarios.clone() {
            if !is_satisfiable(m, conds) || val.is_null() || defer_value_constraints(m, rid, prop_path, val, conds) {
                continue;
            }
            let evaluations = evaluate_value_composition_branches(val, &schema.one_of, defs, prop_path);
            if ConditionMatchState::exactly_one(evaluations.iter().map(|evaluation| evaluation.state))
                == ConditionMatchState::ProvenFalse
            {
                out.push(build_composition_diagnostic(
                    "F3018",
                    CompositionKind::OneOf,
                    &evaluations,
                    m,
                    rid,
                    prop_path,
                    None,
                    Some(val),
                    condition_map(conds),
                ));
            }
        }
    }

    // if/then/else: evaluate the condition and enforce only the selected branch.
    for conditional in &schema.if_then_else {
        for (value, conditions) in scenarios.clone() {
            if !is_satisfiable(m, conditions)
                || value.is_null()
                || defer_value_constraints(m, rid, prop_path, value, conditions)
            {
                continue;
            }
            let branch = match condition_schema_value_match_state(&conditional.condition, value, defs, 0) {
                ConditionMatchState::ProvenTrue => &conditional.then_schema,
                ConditionMatchState::ProvenFalse => &conditional.else_schema,
                ConditionMatchState::Unknown => continue,
            };
            let Some(branch_schema) = branch else {
                continue;
            };
            let first_diagnostic = out.len();
            if conditional.enforce_full_branch {
                if !schema_value_matches(value, branch_schema, defs, 0) {
                    out.push(build_diagnostic_conditional(
                        "F3017",
                        "Value does not satisfy conditional schema constraint",
                        m,
                        rid,
                        prop_path,
                        None,
                        condition_map(conditions),
                    ));
                }
            } else {
                let _scenario_filter_scope = ScenarioFilterScope::enter(conditions.clone());
                validate_direct_bundled_conditional_constraints(
                    out,
                    m,
                    rid,
                    resource_type,
                    branch_schema,
                    defs,
                    prop_path,
                );
            }
            apply_diagnostic_rule(out, first_diagnostic, conditional.diagnostic_rule.as_ref());
        }
    }
}

fn validate_failed_any_of_formats(
    out: &mut Vec<Diagnostic>,
    m: &Arc<SemanticModel>,
    rid: &str,
    prop_path: &str,
    schema: &PropSchema,
    defs: &HashMap<String, PropSchema>,
    value: &serde_json::Value,
    conditions: &HashMap<String, bool>,
) {
    let mut reported_formats = HashSet::new();
    if let Some(format) = &schema.format {
        reported_formats.insert(format.clone());
    }

    for branch in &schema.any_of {
        let resolved_branch = branch.resolve(defs);
        let Some(format) = resolved_branch.format.as_deref() else {
            continue;
        };
        if reported_formats.insert(format.to_string()) {
            validate_format_scenario(out, m, rid, prop_path, format, value, conditions, false);
        }
    }
}

fn validate_format(
    out: &mut Vec<Diagnostic>,
    m: &Arc<SemanticModel>,
    rid: &str,
    prop_path: &str,
    format: &str,
    scenarios: &[(serde_json::Value, HashMap<String, bool>)],
    schema_pattern_failures: &[(serde_json::Value, HashMap<String, bool>)],
) {
    for (value, conditions) in scenarios {
        let schema_pattern_failed = schema_pattern_failures
            .iter()
            .any(|(pattern_value, pattern_conditions)| pattern_value == value && pattern_conditions == conditions);
        validate_format_scenario(out, m, rid, prop_path, format, value, conditions, schema_pattern_failed);
    }
}

#[allow(clippy::too_many_arguments)]
fn validate_format_scenario(
    out: &mut Vec<Diagnostic>,
    m: &Arc<SemanticModel>,
    rid: &str,
    prop_path: &str,
    format: &str,
    value: &serde_json::Value,
    conditions: &HashMap<String, bool>,
    schema_pattern_failed: bool,
) {
    let Some(pattern) = FORMAT_PATTERNS.get(format) else {
        return;
    };
    if !is_satisfiable(m, conditions)
        || value.is_null()
        || m.is_from_intrinsic(rid, prop_path)
        || defer_value_constraints(m, rid, prop_path, value, conditions)
    {
        return;
    }
    let Some(string_value) = coerce_to_string(value) else {
        return;
    };
    if ec2_resolves_ssm_image_alias(m, rid, prop_path, format, &string_value) || pattern.is_match(&string_value) {
        return;
    }

    let rule_id = format_rule_for_format(format).unwrap_or("E1103");
    if rule_id == "E1155" && schema_pattern_failed {
        return;
    }
    out.push(build_diagnostic_conditional(
        rule_id,
        &format!("{} does not match format '{}'", format_value(value), format),
        m,
        rid,
        prop_path,
        None,
        condition_map(conditions),
    ));
}

fn validate_lifecycle(out: &mut Vec<Diagnostic>, store: &CompiledSchemaStore, model: &Arc<SemanticModel>) {
    let lifecycle = store.lifecycle();
    for (rid, res) in &model.resources {
        if let Some(entry) = lifecycle.resource_lifecycle(&res.resource_type) {
            let (rule_id, msg) = match (entry.status.as_str(), entry.date.as_deref()) {
                ("shutdown", Some(d)) => (
                    "E3710",
                    format!("Resource type '{}' is from a service that was shut down on {}", res.resource_type, d),
                ),
                ("shutdown", None) => (
                    "E3710",
                    format!("Resource type '{}' is from a service that has been shut down", res.resource_type),
                ),
                ("sunset", Some(d)) => (
                    "W3696",
                    format!(
                        "Resource type '{}' is from a service that will be shut down on {}. Plan to migrate to an alternative",
                        res.resource_type, d
                    ),
                ),
                ("sunset", None) => {
                    ("W3696", format!("Resource type '{}' is from a service that is sunsetting", res.resource_type))
                }
                ("maintenance", Some(d)) => (
                    "W3697",
                    format!(
                        "Resource type '{}' is from a service in maintenance mode since {}. Consider migrating to an alternative",
                        res.resource_type, d
                    ),
                ),
                ("maintenance", None) => {
                    ("W3697", format!("Resource type '{}' is from a service in maintenance mode", res.resource_type))
                }
                _ => continue,
            };
            out.push(build_diagnostic(rule_id, &msg, model, rid, "", None));
        }

        if (res.resource_type == "AWS::Lambda::Function" || res.resource_type == SAM_FUNCTION_TYPE)
            // Only a literal Runtime string is validated against the deprecation
            // list; a Runtime produced by an intrinsic (e.g. Fn::FindInMap)
            // resolves at deploy time and is handled by the intrinsic rules
            // instead.
            && !model.is_from_intrinsic(rid, "Properties.Runtime")
        {
            for (val, _) in &model.resolve_scenarios_json(rid, "Properties.Runtime") {
                let Some(runtime) = val.as_str() else {
                    continue;
                };
                // All three deprecation bands share one dated message; only the
                // rule id and severity differ by how far the runtime is through
                // its lifecycle. The band is a snapshot taken at data-sync time.
                let (rule_id, band) = if lifecycle.is_runtime_eol(runtime) {
                    ("E2533", Some(RuntimeLifecycleBand::EndOfLife))
                } else if lifecycle.is_runtime_create_blocked(runtime) {
                    ("E2531", Some(RuntimeLifecycleBand::CreateBlocked))
                } else if lifecycle.is_runtime_deprecated(runtime) {
                    ("W2531", Some(RuntimeLifecycleBand::Deprecated))
                } else {
                    ("", None)
                };
                if let Some(band) = band {
                    out.push(build_diagnostic(
                        rule_id,
                        &runtime_deprecation_message(lifecycle, runtime, band),
                        model,
                        rid,
                        "Properties.Runtime",
                        None,
                    ));
                }
            }
        }
    }
}

#[derive(Clone, Copy)]
enum RuntimeLifecycleBand {
    Deprecated,
    CreateBlocked,
    EndOfLife,
}

/// Builds the dated runtime-deprecation message using the lifecycle band from
/// the embedded data snapshot. A string successor renders single-quoted; a
/// missing successor renders as bare `None` (Python `repr`).
fn runtime_deprecation_message(
    lifecycle: &crate::store::LifecycleStore,
    runtime: &str,
    band: RuntimeLifecycleBand,
) -> String {
    let Some(dates) = lifecycle.runtime_lifecycle(runtime) else {
        return format!("Runtime '{}' is deprecated", runtime);
    };
    let successor = match &dates.successor {
        Some(s) => format!("'{}'", s),
        None => "None".to_string(),
    };
    let (creation_status, update_status) = match band {
        RuntimeLifecycleBand::Deprecated => ("will be disabled", "will be disabled"),
        RuntimeLifecycleBand::CreateBlocked => ("was disabled", "will be disabled"),
        RuntimeLifecycleBand::EndOfLife => ("was disabled", "were disabled"),
    };
    format!(
        "Runtime '{}' was deprecated on '{}'. Creation {} on '{}', and updates {} on '{}'. Please consider updating to {}",
        runtime, dates.deprecated, creation_status, dates.create_block, update_status, dates.update_block, successor
    )
}

static SNS_SERVICE_PRINCIPAL: LazyLock<Arc<CompiledPattern>> = LazyLock::new(|| {
    compile_pattern(r"^sns(\.[a-z]{2}(-gov|-iso[a-z]?)?-[a-z]+-[0-9]+)?\.amazonaws\.com$")
        .expect("SNS service principal pattern is valid")
});

fn lambda_permission_source_type(principal: &str) -> Option<(&'static str, &'static str)> {
    if principal == "s3.amazonaws.com" {
        Some(("AWS::S3::Bucket", "an S3 Bucket"))
    } else if SNS_SERVICE_PRINCIPAL.is_match(principal) {
        Some(("AWS::SNS::Topic", "an SNS Topic"))
    } else {
        None
    }
}

fn validate_lambda_permission_source_fallback(
    out: &mut Vec<Diagnostic>,
    store: &CompiledSchemaStore,
    model: &Arc<SemanticModel>,
    resource_id: &str,
) {
    if model.resource(resource_id).is_none_or(|resource| resource.resource_type != "AWS::Lambda::Permission") {
        return;
    }
    let principal_scenarios = outer_resolved_scenarios(model, resource_id, "Properties.Principal");
    let source_scenarios = outer_resolved_scenarios(model, resource_id, "Properties.SourceArn");
    for (principal, principal_conditions) in &principal_scenarios {
        let principal = resolved_value_to_json(principal);
        let Some(principal) = principal.as_str() else { continue };
        let Some((expected_type, expected_description)) = lambda_permission_source_type(principal) else { continue };
        for (source, source_conditions) in &source_scenarios {
            let ResolvedValue::Reference { target, kind: RefKind::GetAtt { attr } } = source else { continue };
            if attr != "Arn" {
                continue;
            }
            let Some(target_resource) = model.resources.get(target) else { continue };
            if target_resource.resource_type == expected_type {
                continue;
            }
            if !target_resource.resource_type.starts_with("AWS::")
                || is_custom_resource_type(&target_resource.resource_type)
                || store.get(&target_resource.resource_type).is_none()
            {
                continue;
            }
            let Some(world) = try_merge_assignments(principal_conditions, source_conditions) else { continue };
            if !is_satisfiable(model, &world)
                || out.iter().any(|diagnostic| {
                    diagnostic.rule_id == "W3664"
                        && diagnostic.resource_logical_id() == Some(resource_id)
                        && diagnostic.condition_scenario.as_ref().is_none_or(|existing| {
                            try_merge_assignments(existing, &world).is_some_and(|merged| is_satisfiable(model, &merged))
                        })
                })
            {
                continue;
            }
            out.push(build_diagnostic_conditional(
                "W3664",
                &format!(
                    "SourceArn references '{target}' (type '{}') but Principal '{principal}' expects {expected_description}",
                    target_resource.resource_type
                ),
                model,
                resource_id,
                "Properties.SourceArn",
                None,
                condition_map(&world),
            ));
        }
    }
}

fn validate_extensions(
    out: &mut Vec<Diagnostic>,
    store: &CompiledSchemaStore,
    model: &Arc<SemanticModel>,
    rid: &str,
    res: &ResolvedResource,
) {
    let Some(exts) = store.gather_extensions().get(&res.resource_type) else {
        validate_lambda_permission_source_fallback(out, store, model, rid);
        return;
    };
    for extension in exts {
        let Some(rule_id) = extension.get("ruleId").and_then(serde_json::Value::as_str) else {
            continue;
        };
        let Some(all_matches) = extension.get("allMatches").and_then(serde_json::Value::as_bool) else {
            continue;
        };
        let Some(schema) = extension.get("schema") else {
            continue;
        };
        if schema.get("cfnGather").is_some() {
            let first_diagnostic = out.len();
            validate_cfn_gather(out, store, model, rid, schema, rule_id, |reference_path| {
                let path = format!(
                    "Properties.{}",
                    reference_path.trim_start_matches('/').replace('/', ".").replace('*', "{}")
                );
                outer_resolved_scenarios(model, rid, &path)
            });
            if rule_id == "E3714" {
                // EC2 pairs each interface's groups with its own subnet. Gathering both
                // fields through independent wildcards would also compare unrelated interfaces.
                let interfaces =
                    model.resolve_list_member_scenarios_shared(rid, "Properties.LaunchTemplateData.NetworkInterfaces");
                for interface in interfaces.iter() {
                    validate_cfn_gather(out, store, model, rid, schema, rule_id, |reference_path| {
                        let field_path = match reference_path {
                            "/LaunchTemplateData/SecurityGroupIds/*" => "Groups.{}",
                            "/LaunchTemplateData/NetworkInterfaces/*/SubnetId" => "SubnetId",
                            _ => return Vec::new(),
                        };
                        let mut scenarios = Vec::new();
                        if let Some(field) = resolved_value_at_path(&interface.value, field_path) {
                            collect_outer_resolved_scenarios(&field, &interface.conditions, &mut scenarios);
                        }
                        scenarios
                    });
                }
            }
            let rule = DiagnosticRule { rule_id: rule_id.to_string(), all_matches };
            apply_diagnostic_rule(out, first_diagnostic, Some(&rule));
        }
    }
    validate_lambda_permission_source_fallback(out, store, model, rid);
}

fn gather_reference_targets(
    store: &CompiledSchemaStore,
    model: &Arc<SemanticModel>,
    scenarios: Vec<(ResolvedValue, HashMap<String, bool>)>,
    type_only: bool,
) -> Vec<(String, HashMap<String, bool>)> {
    let mut targets = BTreeMap::new();
    for (value, conditions) in scenarios {
        if let ResolvedValue::Reference { target, kind } = value
            && let Some(resource) = model.resources.get(&target)
            && match kind {
                RefKind::Ref => true,
                RefKind::GetAtt { attr } => {
                    // Any attribute identifies its owner when only that owner's resource type is requested.
                    type_only
                        || (resource.resource_type == "AWS::EC2::SecurityGroup" && attr == "GroupId")
                        || store
                            .get(&resource.resource_type)
                            .is_some_and(|schema| schema.primary_identifier.as_slice() == [attr])
                }
                _ => false,
            }
            && assignment_uses_only_defined_conditions(model, &conditions)
            && let Some(conditions) = model.merge_provably_reachable_conditions(&target, &conditions, &HashMap::new())
        {
            targets.entry((target, canonical_assignment(&conditions))).or_insert(conditions);
        }
    }
    targets.into_iter().map(|((target, _), conditions)| (target, conditions)).collect()
}

#[derive(Clone)]
struct GatherPropertySource {
    resource_id: String,
    property_path: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum GatherIdentityKind {
    Literal,
    Resource,
}

#[derive(Clone)]
struct GatherPropertyScenario {
    value: serde_json::Value,
    conditions: HashMap<String, bool>,
    identity_kind: Option<GatherIdentityKind>,
}

#[derive(Clone)]
struct GatherSlotScenario {
    value: serde_json::Value,
    conditions: HashMap<String, bool>,
    sources: HashMap<String, GatherPropertySource>,
    identity_kinds: HashMap<String, GatherIdentityKind>,
}

#[derive(Clone)]
struct GatherContextScenario {
    value: serde_json::Map<String, serde_json::Value>,
    conditions: HashMap<String, bool>,
    sources: HashMap<String, GatherPropertySource>,
    identity_kinds: HashMap<String, GatherIdentityKind>,
}

fn gather_resource_identity(
    store: &CompiledSchemaStore,
    model: &SemanticModel,
    value: &ResolvedValue,
    reference_attribute: &str,
) -> Option<String> {
    let ResolvedValue::Reference { target, kind } = value else {
        return None;
    };
    let resource = model.resources.get(target)?;
    let schema = store.get(&resource.resource_type)?;
    // SecurityGroup's primary "Id" can be a name, while the GroupId attribute
    // always carries its physical ID. A group with an explicit VpcId returns that ID from Ref.
    if reference_attribute == "GroupId" && resource.resource_type == "AWS::EC2::SecurityGroup" {
        return match kind {
            RefKind::Ref if model.has_property(target, "Properties.VpcId") => Some(target.clone()),
            RefKind::GetAtt { attr } if attr == "GroupId" => Some(target.clone()),
            _ => None,
        };
    }
    if schema.primary_identifier.len() != 1 || schema.primary_identifier[0] != reference_attribute {
        return None;
    }
    match kind {
        RefKind::Ref => Some(target.clone()),
        RefKind::GetAtt { attr } if attr == reference_attribute => Some(target.clone()),
        RefKind::GetAtt { .. } | RefKind::Sub { .. } | RefKind::DependsOn => None,
    }
}

fn gather_identity_scenarios(
    store: &CompiledSchemaStore,
    model: &Arc<SemanticModel>,
    target: &str,
    target_conditions: &HashMap<String, bool>,
    property_path: &str,
    reference_attribute: &str,
) -> (Vec<GatherPropertyScenario>, bool) {
    let mut has_reachable_source = false;
    let scenarios = model
        .resolve_scenarios_shared(target, property_path)
        .iter()
        .filter_map(|(resolved, conditions)| {
            let world = try_merge_assignments(target_conditions, conditions)?;
            if !is_satisfiable(model, &world) {
                return None;
            }
            has_reachable_source = true;
            if is_resolved_null(resolved) {
                return Some(GatherPropertyScenario {
                    value: serde_json::Value::Null,
                    conditions: world,
                    identity_kind: None,
                });
            }
            if let Some(identity) = gather_resource_identity(store, model, resolved, reference_attribute) {
                return Some(GatherPropertyScenario {
                    value: serde_json::Value::String(identity),
                    conditions: world,
                    identity_kind: Some(GatherIdentityKind::Resource),
                });
            }
            if contains_dynamic_resolved(resolved) {
                return None;
            }
            let value = resolved_value_to_json(resolved);
            if !value.is_string()
                || json_contains_markers(&value)
                || defer_value_constraints(model, target, property_path, &value, &world)
            {
                return None;
            }
            Some(GatherPropertyScenario { value, conditions: world, identity_kind: Some(GatherIdentityKind::Literal) })
        })
        .collect();
    (scenarios, has_reachable_source)
}

fn mask_unresolved_gather_leaves(
    model: &Arc<SemanticModel>,
    resource: &str,
    path: &str,
    conditions: &HashMap<String, bool>,
    value: &mut serde_json::Value,
) {
    if is_unresolved_value_marker(value) {
        return;
    }
    match value {
        serde_json::Value::Array(items) => {
            for (index, item) in items.iter_mut().enumerate() {
                mask_unresolved_gather_leaves(
                    model,
                    resource,
                    &append_property_path(path, &index.to_string()),
                    conditions,
                    item,
                );
            }
        }
        serde_json::Value::Object(properties) => {
            for (name, child) in properties {
                mask_unresolved_gather_leaves(model, resource, &append_property_path(path, name), conditions, child);
            }
        }
        _ if defer_value_constraints(model, resource, path, value, conditions) => {
            *value = serde_json::json!({MARKER_DYNAMIC: "deployment-time value"});
        }
        _ => {}
    }
}

fn gather_value_scenarios(
    model: &Arc<SemanticModel>,
    target: &str,
    target_conditions: &HashMap<String, bool>,
    property_path: &str,
) -> (Vec<GatherPropertyScenario>, bool) {
    let has_reachable_source = model.resolve_unexpanded(target, property_path).is_some();
    let scenarios = model
        .resolve_scenarios_shared(target, property_path)
        .iter()
        .filter_map(|(resolved, conditions)| {
            let world = try_merge_assignments(target_conditions, conditions)?;
            if !is_satisfiable(model, &world) {
                return None;
            }
            let mut value = resolved_value_to_json(resolved);
            mask_unresolved_gather_leaves(model, target, property_path, &world, &mut value);
            if is_unresolved_value_marker(&value) {
                return None;
            }
            Some(GatherPropertyScenario { value, conditions: world, identity_kind: None })
        })
        .collect();
    (scenarios, has_reachable_source)
}

fn gather_slot_values(
    store: &CompiledSchemaStore,
    model: &Arc<SemanticModel>,
    target: &str,
    target_conditions: &HashMap<String, bool>,
    properties: Option<&serde_json::Map<String, serde_json::Value>>,
) -> Vec<GatherSlotScenario> {
    let mut variants = vec![(serde_json::Map::new(), target_conditions.clone(), HashMap::new(), HashMap::new())];
    let Some(properties) = properties else {
        return vec![GatherSlotScenario {
            value: serde_json::Value::Object(serde_json::Map::new()),
            conditions: target_conditions.clone(),
            sources: HashMap::new(),
            identity_kinds: HashMap::new(),
        }];
    };

    for (property_name, definition) in properties {
        if definition.as_str() == Some("$type") {
            let Some(resource) = model.resources.get(target) else { return Vec::new() };
            for (properties, _, _, _) in &mut variants {
                properties.insert(property_name.clone(), serde_json::Value::String(resource.resource_type.clone()));
            }
            continue;
        }
        let (path, default_value, reference_attribute) = match definition {
            serde_json::Value::String(path) => (Some(path.as_str()), None, None),
            _ => (
                definition.get("path").and_then(serde_json::Value::as_str),
                definition.get("default"),
                definition.get("resolveReference").and_then(serde_json::Value::as_str),
            ),
        };
        let resolved_path = path.map(|path| format!("Properties.{}", path.trim_start_matches('/').replace('/', ".")));
        let (mut property_scenarios, has_reachable_source) = match (resolved_path.as_deref(), reference_attribute) {
            (Some(property_path), Some(reference_attribute)) => {
                gather_identity_scenarios(store, model, target, target_conditions, property_path, reference_attribute)
            }
            (Some(property_path), None) => gather_value_scenarios(model, target, target_conditions, property_path),
            (None, _) => (Vec::new(), false),
        };
        if property_scenarios.is_empty() {
            if has_reachable_source {
                // Substituting a default for authored but opaque state would turn an unknown deployment value into fact.
                return Vec::new();
            }
            property_scenarios.push(GatherPropertyScenario {
                value: serde_json::Value::Null,
                conditions: target_conditions.clone(),
                identity_kind: None,
            });
        }
        if let Some(default_value) = default_value {
            for scenario in property_scenarios.iter_mut().filter(|scenario| scenario.value.is_null()) {
                scenario.value.clone_from(default_value);
                if reference_attribute.is_some() && default_value.is_string() {
                    scenario.identity_kind = Some(GatherIdentityKind::Literal);
                }
            }
        }

        let mut expanded = Vec::new();
        'variants: for (properties, conditions, sources, identity_kinds) in &variants {
            for property_scenario in &property_scenarios {
                let Some(world) = try_merge_assignments(conditions, &property_scenario.conditions) else {
                    continue;
                };
                if !is_satisfiable(model, &world) {
                    continue;
                }
                if expanded.len() == MAX_GROUP_SCENARIO_ASSIGNMENTS {
                    model.record_budget_exhaustion(BudgetKind::SchemaScenarioAssignments);
                    break 'variants;
                }
                let mut candidate = properties.clone();
                candidate.insert(property_name.clone(), property_scenario.value.clone());
                let mut candidate_sources = sources.clone();
                if let Some(property_path) = &resolved_path {
                    candidate_sources.insert(
                        property_name.clone(),
                        GatherPropertySource { resource_id: target.to_string(), property_path: property_path.clone() },
                    );
                }
                let mut candidate_identity_kinds = identity_kinds.clone();
                if let Some(identity_kind) = property_scenario.identity_kind {
                    candidate_identity_kinds.insert(property_name.clone(), identity_kind);
                }
                expanded.push((candidate, world, candidate_sources, candidate_identity_kinds));
            }
        }
        variants = expanded;
        if variants.is_empty() {
            break;
        }
    }

    variants
        .into_iter()
        .map(|(value, conditions, sources, identity_kinds)| GatherSlotScenario {
            value: serde_json::Value::Object(value),
            conditions,
            sources,
            identity_kinds,
        })
        .collect()
}

fn gather_identity_kinds_are_mixed(identity_kinds: &HashMap<String, GatherIdentityKind>) -> bool {
    let mut kinds = identity_kinds.values();
    let Some(first) = kinds.next() else {
        return false;
    };
    kinds.any(|kind| kind != first)
}

/// A group can also be used in a VPC explicitly associated with it. A mismatch
/// requires a world in which every association is absent or has a different endpoint.
fn unassociated_vpc_worlds(
    store: &CompiledSchemaStore,
    model: &Arc<SemanticModel>,
    associations: &[String],
    context: &GatherContextScenario,
) -> Vec<HashMap<String, bool>> {
    let Some(group) = context.sources.get("securityGroup.VpcId") else { return Vec::new() };
    let Some(vpc) = context.value.get("subnet").and_then(|subnet| subnet.get("VpcId")) else { return Vec::new() };
    let Some(vpc_kind) = context.identity_kinds.get("subnet.VpcId") else { return Vec::new() };
    let group_id = serde_json::Value::String(group.resource_id.clone());
    let mut worlds = vec![context.conditions.clone()];
    for association in associations {
        let mut excluded = Vec::new();
        let mut active = HashMap::new();
        if let Some(condition) = model.resources.get(association).and_then(|resource| resource.condition.as_ref()) {
            excluded.push(HashMap::from([(condition.clone(), false)]));
            active.insert(condition.clone(), true);
        }
        for (path, attribute, expected, kind) in [
            ("Properties.GroupId", "GroupId", &group_id, GatherIdentityKind::Resource),
            ("Properties.VpcId", "VpcId", vpc, *vpc_kind),
        ] {
            let (endpoints, _) = gather_identity_scenarios(store, model, association, &active, path, attribute);
            excluded.extend(endpoints.into_iter().filter_map(|endpoint| {
                (endpoint.value.is_null() || (endpoint.identity_kind == Some(kind) && endpoint.value != *expected))
                    .then_some(endpoint.conditions)
            }));
        }
        // A known different endpoint rules out the association even if its
        // other endpoint is opaque. An unresolved endpoint cannot prove inequality.
        minimize_key_scenario_assignments(&mut excluded);
        let Some(remaining) = intersect_scenario_assignments(model, &worlds, &excluded) else { return Vec::new() };
        worlds = remaining.into_iter().filter(|world| assignment_is_proven_satisfiable(model, world)).collect();
        if worlds.is_empty() {
            break;
        }
    }
    worlds
}

fn validate_cfn_gather(
    out: &mut Vec<Diagnostic>,
    store: &CompiledSchemaStore,
    model: &Arc<SemanticModel>,
    rid: &str,
    ext: &serde_json::Value,
    rule_id: &str,
    resolve_reference: impl Fn(&str) -> Vec<(ResolvedValue, HashMap<String, bool>)>,
) {
    let Some(gather_def) = ext.get("cfnGather") else {
        return;
    };
    let Some(gather_slots) = gather_def.get("gather").and_then(|value| value.as_object()) else {
        return;
    };
    let Some(schema) = gather_def.get("schema") else {
        return;
    };
    let Some(resource_conditions) = active_scenario_filter(model, rid) else {
        return;
    };

    let mut contexts = vec![GatherContextScenario {
        value: serde_json::Map::new(),
        conditions: resource_conditions,
        sources: HashMap::new(),
        identity_kinds: HashMap::new(),
    }];
    for (slot_name, slot_definition) in gather_slots {
        let Some(slot) = slot_definition.as_object() else {
            continue;
        };
        let properties = slot.get("properties").and_then(serde_json::Value::as_object);
        let reference_path = slot.get("reference").and_then(serde_json::Value::as_str);
        let targets = match reference_path {
            Some(reference_path) => {
                let type_only = properties.is_some_and(|fields| {
                    !fields.is_empty() && fields.values().all(|field| field.as_str() == Some("$type"))
                });
                gather_reference_targets(store, model, resolve_reference(reference_path), type_only)
            }
            None => vec![(rid.to_string(), HashMap::new())],
        };
        if reference_path.is_some() && targets.is_empty() {
            return;
        }
        let expected_type = slot
            .get("filter")
            .and_then(serde_json::Value::as_object)
            .and_then(|filter| filter.get("type"))
            .and_then(serde_json::Value::as_str);
        let slot_values: Vec<GatherSlotScenario> = targets
            .iter()
            .filter(|(target, _)| {
                expected_type.is_none_or(|expected| {
                    model.resources.get(target).is_some_and(|resource| resource.resource_type == expected)
                })
            })
            .flat_map(|(target, conditions)| gather_slot_values(store, model, target, conditions, properties))
            .collect();
        if slot_values.is_empty() {
            if reference_path.is_some() {
                return;
            }
            continue;
        }

        let mut expanded = Vec::new();
        'contexts: for context in &contexts {
            for slot_value in &slot_values {
                let Some(world) = try_merge_assignments(&context.conditions, &slot_value.conditions) else {
                    continue;
                };
                if !assignment_is_proven_satisfiable(model, &world) {
                    continue;
                }
                if expanded.len() == MAX_GROUP_SCENARIO_ASSIGNMENTS {
                    model.record_budget_exhaustion(BudgetKind::SchemaScenarioAssignments);
                    break 'contexts;
                }
                let mut candidate = context.value.clone();
                candidate.insert(slot_name.clone(), slot_value.value.clone());
                let mut sources = context.sources.clone();
                sources.extend(
                    slot_value
                        .sources
                        .iter()
                        .map(|(property, source)| (format!("{slot_name}.{property}"), source.clone())),
                );
                let mut identity_kinds = context.identity_kinds.clone();
                identity_kinds.extend(
                    slot_value.identity_kinds.iter().map(|(property, kind)| (format!("{slot_name}.{property}"), *kind)),
                );
                expanded.push(GatherContextScenario { value: candidate, conditions: world, sources, identity_kinds });
            }
        }
        contexts = expanded;
        if contexts.is_empty() {
            return;
        }
    }

    let associations =
        if rule_id == "E3714" { model.resources_of_type("AWS::EC2::SecurityGroupVpcAssociation") } else { &[] };
    for context in contexts {
        if gather_identity_kinds_are_mixed(&context.identity_kinds) {
            continue;
        }
        let association_worlds;
        let worlds = if associations.is_empty() {
            std::slice::from_ref(&context.conditions)
        } else {
            if context.value.get("securityGroup").and_then(|group| group.get("VpcId"))
                == context.value.get("subnet").and_then(|subnet| subnet.get("VpcId"))
            {
                continue;
            }
            association_worlds = unassociated_vpc_worlds(store, model, associations, &context);
            association_worlds.as_slice()
        };
        let context_value = serde_json::Value::Object(context.value);
        let resolved_schema = resolve_data_in_schema(schema, &context_value);
        for world in worlds {
            evaluate_gather_schema(out, model, rid, &resolved_schema, &context_value, rule_id, world, &context.sources);
        }
    }
}

const GATHER_NUMERIC_SCHEMA_KEYWORDS: &[&str] =
    &["minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "multipleOf"];

fn normalize_gather_schema_value(keyword: &str, value: serde_json::Value) -> serde_json::Value {
    if !GATHER_NUMERIC_SCHEMA_KEYWORDS.contains(&keyword) {
        return value;
    }
    value
        .as_str()
        .and_then(|scalar| scalar.parse::<serde_json::Number>().ok())
        .map(serde_json::Value::Number)
        .unwrap_or(value)
}

fn resolve_data_in_schema(schema: &serde_json::Value, context: &serde_json::Value) -> serde_json::Value {
    match schema {
        serde_json::Value::Object(obj) => {
            if let Some(lookup) = obj.get("$lookup").and_then(|v| v.as_object()) {
                let key = lookup
                    .get("key")
                    .map(|k| resolve_data_in_schema(k, context))
                    .and_then(|v| v.as_str().map(String::from));
                let map = lookup.get("map").and_then(|v| v.as_object());
                if let (Some(k), Some(m)) = (key, map) {
                    return m.get(&k).cloned().unwrap_or(serde_json::Value::Null);
                }
                return serde_json::Value::Null;
            }
            if let Some(pointer) = obj.get("$data").and_then(|v| v.as_str()) {
                return resolve_json_pointer(context, pointer);
            }
            let mut result = serde_json::Map::new();
            for (keyword, value) in obj {
                let resolved = resolve_data_in_schema(value, context);
                result.insert(keyword.clone(), normalize_gather_schema_value(keyword, resolved));
            }
            serde_json::Value::Object(result)
        }
        serde_json::Value::Array(arr) => {
            serde_json::Value::Array(arr.iter().map(|v| resolve_data_in_schema(v, context)).collect())
        }
        other => other.clone(),
    }
}

fn resolve_json_pointer(root: &serde_json::Value, pointer: &str) -> serde_json::Value {
    let parts: Vec<&str> = pointer.trim_start_matches('/').split('/').collect();
    let mut current = root;
    for part in &parts {
        if part.is_empty() {
            continue;
        }
        current = match current {
            serde_json::Value::Object(m) => match m.get(*part) {
                Some(v) => v,
                None => return serde_json::Value::Null,
            },
            serde_json::Value::Array(a) => match part.parse::<usize>() {
                Ok(idx) => match a.get(idx) {
                    Some(v) => v,
                    None => return serde_json::Value::Null,
                },
                Err(_) => return serde_json::Value::Null,
            },
            _ => return serde_json::Value::Null,
        };
    }
    current.clone()
}

fn enforce_full_branch_conditionals(schema: &mut PropSchema) {
    for nested in schema
        .not_schema
        .iter_mut()
        .chain(&mut schema.contains)
        .chain(schema.member_constraints.as_mut().and_then(|fields| fields.property_names.as_mut()))
    {
        enforce_full_branch_conditionals(nested);
    }
    for nested in schema.properties.values_mut().chain(schema.pattern_properties.values_mut()) {
        enforce_full_branch_conditionals(nested);
    }
    if let Some(dependencies) = schema.schema_dependencies.as_mut() {
        for nested in dependencies.values_mut() {
            enforce_full_branch_conditionals(nested);
        }
    }
    if let Some(items) = schema.items.as_mut() {
        enforce_full_branch_conditionals(items);
    }
    for branch in schema.all_of.iter_mut().chain(schema.any_of.iter_mut()).chain(schema.one_of.iter_mut()) {
        enforce_full_branch_conditionals(branch);
    }
    for conditional in &mut schema.if_then_else {
        conditional.enforce_full_branch = true;
        for branch in conditional.then_schema.iter_mut().chain(conditional.else_schema.iter_mut()) {
            enforce_full_branch_conditionals(branch);
        }
    }
}

fn gather_failure_source<'a>(
    failure_path: &str,
    sources: &'a HashMap<String, GatherPropertySource>,
) -> Option<(&'a str, String)> {
    let (gathered_path, source) = sources
        .iter()
        .filter(|(gathered_path, _)| {
            failure_path == gathered_path.as_str()
                || failure_path.strip_prefix(gathered_path.as_str()).is_some_and(|suffix| suffix.starts_with('.'))
        })
        .max_by_key(|(gathered_path, _)| gathered_path.len())?;
    let suffix = failure_path.strip_prefix(gathered_path).unwrap_or_default();
    Some((source.resource_id.as_str(), format!("{}{suffix}", source.property_path)))
}

fn evaluate_gather_schema(
    out: &mut Vec<Diagnostic>,
    model: &Arc<SemanticModel>,
    rid: &str,
    schema: &serde_json::Value,
    context: &serde_json::Value,
    rule_id: &str,
    conditions: &HashMap<String, bool>,
    sources: &HashMap<String, GatherPropertySource>,
) {
    let schema = schema.get("cfnContext").and_then(|wrapper| wrapper.get("schema")).unwrap_or(schema);
    let mut compiled: PropSchema = compile_prop_schema(schema, BuildRefSiblings::Ignore).into();
    enforce_full_branch_conditionals(&mut compiled);
    for failure in schema_value_failure_reasons(context, &compiled, &HashMap::new(), 0, "") {
        let source = gather_failure_source(&failure.property_path, sources);
        let (diagnostic_resource, diagnostic_path) = source.unwrap_or_else(|| (rid, KEY_PROPERTIES.to_string()));
        out.push(build_diagnostic_conditional(
            rule_id,
            &failure.message,
            model,
            diagnostic_resource,
            &diagnostic_path,
            None,
            condition_map(conditions),
        ));
    }
}

fn describe_resolution(m: &Arc<SemanticModel>, rid: &str, prop_path: &str) -> Option<String> {
    let top_level_path;
    let (val, value_path) = match m.resolve(rid, prop_path) {
        Some(val) => (val, prop_path),
        None => {
            let stripped = prop_path.strip_prefix("Properties.")?;
            let top = stripped.split('.').next()?;
            let val = m.resources.get(rid)?.properties.get(top)?;
            top_level_path = format!("Properties.{}", top);
            (val, top_level_path.as_str())
        }
    };
    match val {
        ResolvedValue::Reference { target, kind } => {
            let kind_str = match kind {
                RefKind::Ref => "Ref",
                RefKind::GetAtt { attr: a } => {
                    return Some(format!("GetAtt {}.{}", target, a));
                }
                RefKind::Sub { var: _ } => "Sub",
                RefKind::DependsOn => return None,
            };
            Some(format!("{} to '{}'", kind_str, target))
        }
        ResolvedValue::Enum { variants: _ } => Some("parameter with AllowedValues".into()),
        ResolvedValue::Conditional { condition: cond, if_true: _, if_false: _ } => {
            Some(format!("Fn::If on condition '{}'", cond))
        }
        ResolvedValue::Dynamic { reason: desc } => Some(format!("dynamic ({})", desc)),
        // A typed value that is unknown until deployment is only a parameter when
        // the model says a parameter produced it. A cross-stack import and a
        // dynamic reference are just as unknown and carry the same declared type,
        // so naming them a parameter would report something the template does not
        // contain - and would print the explanation where a name belongs.
        ResolvedValue::TypedDynamic { reason: desc, param_type: typ } => match m.parameter_name_at(rid, value_path) {
            Some(parameter) => Some(format!("parameter '{}' (type {})", parameter, typ)),
            None => Some(format!("dynamic ({})", desc)),
        },
        _ => None,
    }
}

fn build_diagnostic(
    rule_id: &str,
    msg: &str,
    m: &Arc<SemanticModel>,
    rid: &str,
    prop: &str,
    fix: Option<&str>,
) -> Diagnostic {
    build_diagnostic_conditional(rule_id, msg, m, rid, prop, fix, None)
}

fn build_diagnostic_conditional(
    rule_id: &str,
    msg: &str,
    m: &Arc<SemanticModel>,
    rid: &str,
    prop: &str,
    fix: Option<&str>,
    conds: Option<HashMap<String, bool>>,
) -> Diagnostic {
    let span = if rid.is_empty() {
        resolve_section_span(rule_id, m.as_ref())
    } else {
        let source_path = conds
            .as_ref()
            .and_then(|conditions| m.scenario_source_path(rid, prop, conditions))
            .unwrap_or_else(|| prop.to_string());
        m.resource_span(rid, &source_path)
    };
    RegisteredDiagnostic::new(rule_id, msg)
        .resource(rid, m.resources.get(rid).map(|r| r.resource_type.clone()))
        .property_path(prop)
        .location(span)
        .suggested_fix(fix)
        .condition_scenario(conds)
        .phase(Phase::Schema)
        .build()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compiled::SchemaDependencies;
    use data_source::schema_compiler::{RefSiblings, compile_schema_with, keywords::DIAGNOSTIC_RULE};
    use serde_json::json;

    fn minimize_key_scenario_assignments_reference(assignments: &mut Vec<HashMap<String, bool>>) {
        loop {
            assignments.sort_by_key(canonical_assignment);
            assignments.dedup();
            let mut merged_pair = None;
            'pairs: for left_index in 0..assignments.len() {
                for right_index in left_index + 1..assignments.len() {
                    if let Some(merged) =
                        merge_complementary_assignments(&assignments[left_index], &assignments[right_index])
                    {
                        merged_pair = Some((left_index, right_index, merged));
                        break 'pairs;
                    }
                }
            }
            let Some((left_index, right_index, merged)) = merged_pair else {
                return;
            };
            assignments.remove(right_index);
            assignments.remove(left_index);
            assignments.push(merged);
        }
    }

    fn complete_assignment(condition_names: &[String], world: usize) -> HashMap<String, bool> {
        condition_names
            .iter()
            .enumerate()
            .map(|(index, condition_name)| {
                let bit = condition_names.len() - index - 1;
                (condition_name.clone(), world & (1 << bit) != 0)
            })
            .collect()
    }

    fn current_scenario_filter() -> Option<HashMap<String, bool>> {
        SCENARIO_FILTER.with(|filter| filter.borrow().clone())
    }

    fn diagnostic(rule_id: &str, property_path: &str) -> Diagnostic {
        RegisteredDiagnostic::new(rule_id, "test diagnostic").property_path(property_path).build()
    }

    #[test]
    fn extension_diagnostic_rule_selects_one_relevant_error_and_remaps_any_child_owner() {
        let mut diagnostics = vec![
            diagnostic("F3034", "Properties.Config.Value"),
            diagnostic("W3694", "Properties.Config.Endpoint"),
            diagnostic("E1155", "Properties.Config"),
        ];
        let rule = DiagnosticRule { rule_id: "E3046".to_string(), all_matches: false };

        apply_diagnostic_rule(&mut diagnostics, 0, Some(&rule));

        assert_eq!(diagnostics.len(), 1);
        assert_eq!(diagnostics[0].rule_id, "E3046");
        assert_eq!(diagnostics[0].property_path.as_deref(), Some("Properties.Config"));
        assert_eq!(diagnostics[0].source, RuleOrigin::CfnLint);
    }

    #[test]
    fn extension_diagnostic_rule_preserves_child_rules_when_all_matches_is_enabled() {
        let mut diagnostics =
            vec![diagnostic("F3003", "Properties.Config"), diagnostic("E1155", "Properties.Config.LogGroup")];
        let rule = DiagnosticRule { rule_id: "E3046".to_string(), all_matches: true };

        apply_diagnostic_rule(&mut diagnostics, 0, Some(&rule));

        assert_eq!(
            diagnostics.iter().map(|diagnostic| diagnostic.rule_id.as_str()).collect::<Vec<_>>(),
            ["E3046", "E1155"]
        );
    }

    #[test]
    fn projected_assignment_sets_do_not_require_a_cartesian_merge() {
        let complete = vec![
            HashMap::from([("A".to_string(), true), ("B".to_string(), true), ("C".to_string(), true)]),
            HashMap::from([("A".to_string(), true), ("B".to_string(), false), ("C".to_string(), true)]),
            HashMap::from([("A".to_string(), false), ("B".to_string(), true), ("C".to_string(), false)]),
        ];
        let projected = vec![
            HashMap::from([("A".to_string(), true), ("B".to_string(), true)]),
            HashMap::from([("A".to_string(), false), ("B".to_string(), true)]),
        ];

        assert_eq!(
            merge_projected_assignments(&complete, &projected),
            Some(vec![complete[0].clone(), complete[2].clone()])
        );
        assert!(merge_projected_assignments(&projected, &complete).is_none());
    }

    #[test]
    fn key_scenario_minimization_merges_only_complementary_worlds() {
        let mut complementary = vec![
            HashMap::from([("A".to_string(), true), ("B".to_string(), true)]),
            HashMap::from([("A".to_string(), false), ("B".to_string(), true)]),
        ];
        minimize_key_scenario_assignments(&mut complementary);
        assert_eq!(complementary, vec![HashMap::from([("B".to_string(), true)])]);

        let mut diagonal = vec![
            HashMap::from([("A".to_string(), true), ("B".to_string(), true)]),
            HashMap::from([("A".to_string(), false), ("B".to_string(), false)]),
        ];
        minimize_key_scenario_assignments(&mut diagonal);
        assert_eq!(
            diagonal,
            vec![
                HashMap::from([("A".to_string(), false), ("B".to_string(), false)]),
                HashMap::from([("A".to_string(), true), ("B".to_string(), true)]),
            ]
        );
    }

    #[test]
    fn key_scenario_minimization_matches_greedy_reference_for_all_three_condition_world_sets() {
        let condition_names = ["A", "B", "C"].map(str::to_string);
        let world_count = 1 << condition_names.len();

        for included_worlds in 0..(1 << world_count) {
            let assignments: Vec<HashMap<String, bool>> = (0..world_count)
                .filter(|world| included_worlds & (1 << world) != 0)
                .map(|world| complete_assignment(&condition_names, world))
                .collect();
            let mut expected = assignments.clone();
            minimize_key_scenario_assignments_reference(&mut expected);
            let mut actual = assignments;
            minimize_key_scenario_assignments(&mut actual);

            assert_eq!(actual, expected, "world subset {included_worlds:#010b}");
        }
    }

    #[test]
    fn key_scenario_minimization_matches_greedy_reference_for_mixed_keys_and_duplicates() {
        let cases = [
            vec![
                HashMap::from([("A".to_string(), true)]),
                HashMap::from([("A".to_string(), false), ("B".to_string(), true)]),
            ],
            vec![
                HashMap::from([("A".to_string(), true), ("B".to_string(), true)]),
                HashMap::from([("A".to_string(), true), ("B".to_string(), false)]),
                HashMap::from([("A".to_string(), true)]),
            ],
            vec![
                HashMap::from([("A".to_string(), true), ("B".to_string(), false), ("C".to_string(), false)]),
                HashMap::from([("A".to_string(), true), ("B".to_string(), false), ("C".to_string(), true)]),
                HashMap::from([("A".to_string(), false), ("B".to_string(), false)]),
                HashMap::from([("A".to_string(), false), ("B".to_string(), true), ("C".to_string(), true)]),
            ],
            vec![
                HashMap::from([("A10".to_string(), false), ("a".to_string(), true)]),
                HashMap::from([("A10".to_string(), true), ("a".to_string(), true)]),
                HashMap::from([("A10".to_string(), false), ("A2".to_string(), true)]),
            ],
        ];

        for assignments in cases {
            let mut expected = assignments.clone();
            minimize_key_scenario_assignments_reference(&mut expected);
            let mut actual = assignments;
            minimize_key_scenario_assignments(&mut actual);

            assert_eq!(actual, expected);
        }
    }

    #[test]
    fn key_scenario_minimization_collapses_twelve_condition_cube() {
        let condition_names: Vec<String> = (0..12).map(|index| format!("Condition{index:02}")).collect();
        let mut assignments: Vec<HashMap<String, bool>> =
            (0..(1 << condition_names.len())).rev().map(|world| complete_assignment(&condition_names, world)).collect();

        minimize_key_scenario_assignments(&mut assignments);

        assert_eq!(assignments, vec![HashMap::new()]);
    }

    #[test]
    fn identical_partial_assignment_sets_also_yield_their_compatible_unions() {
        let model = Arc::new(
            SemanticModel::from_bytes(
                br#"
Parameters:
  First: {Type: String, AllowedValues: [on-value, off-value]}
  Second: {Type: String, AllowedValues: [on-value, off-value]}
Conditions:
  A: !Equals [!Ref First, on-value]
  B: !Equals [!Ref Second, on-value]
Resources: {}
"#,
            )
            .unwrap(),
        );
        let a = HashMap::from([("A".to_string(), false)]);
        let b = HashMap::from([("B".to_string(), false)]);
        let combined = HashMap::from([("A".to_string(), false), ("B".to_string(), false)]);
        let partial = vec![a.clone(), b.clone()];

        assert_eq!(merge_scenario_assignments(&model, &partial, &partial), Some(vec![a, combined, b]));
    }

    fn bit_assignment(bits: usize, width: usize) -> HashMap<String, bool> {
        (0..width).map(|bit| (format!("Bit{bit}"), bits & (1usize << bit) != 0)).collect()
    }

    #[test]
    fn indexed_projection_matches_the_subset_across_the_full_group_limit() {
        let complete: Vec<_> = (0..256).map(|bits| bit_assignment(bits, 8)).collect();
        let projected: Vec<_> = (0..127).rev().map(|bits| bit_assignment(bits, 7)).collect();
        let expected: Vec<_> = (0..256).filter(|bits| bits % 128 != 127).map(|bits| bit_assignment(bits, 8)).collect();

        assert_eq!(merge_projected_assignments(&complete, &projected), Some(expected));
    }

    #[test]
    fn irregular_projections_record_exhaustion_when_the_pairwise_merge_exceeds_its_budget() {
        let mut template = json!({"Parameters": {}, "Conditions": {}, "Resources": {}});
        for bit in 0..7 {
            let parameter = format!("Choice{bit}");
            template["Parameters"][&parameter] = json!({"Type": "String", "AllowedValues": ["on", "off"]});
            template["Conditions"][format!("Bit{bit}")] = json!({"Fn::Equals": [{"Ref": parameter}, "on"]});
        }
        let model = Arc::new(SemanticModel::from_bytes(template.to_string().as_bytes()).unwrap());
        let complete: Vec<_> = (0..128).map(|bits| bit_assignment(bits, 7)).collect();
        let mut projected: Vec<_> = (0..64).map(|bits| bit_assignment(bits, 6)).collect();
        projected.push(bit_assignment(0, 5));

        assert!(merge_scenario_assignments(&model, &complete, &projected).is_none());
        assert!(model.exhausted_budget_kinds().contains(&BudgetKind::SchemaScenarioMergeAttempts));
    }

    #[test]
    fn scenario_filter_scope_restores_outer_assignment_after_unwind() {
        reset_scenario_filter();
        let _outer_scope = ScenarioFilterScope::enter(HashMap::from([("Outer".to_string(), true)]));
        let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _inner_scope = ScenarioFilterScope::enter(HashMap::from([("Inner".to_string(), false)]));
            assert_eq!(current_scenario_filter(), Some(HashMap::from([("Inner".to_string(), false)])));
            panic!("exercise unwind cleanup");
        }));
        assert!(unwind.is_err());
        assert_eq!(current_scenario_filter(), Some(HashMap::from([("Outer".to_string(), true)])));
    }

    #[test]
    fn validation_entry_clears_a_stale_scenario_filter() {
        SCENARIO_FILTER.with(|filter| {
            filter.replace(Some(HashMap::from([("PreviousTemplate".to_string(), true)])));
        });
        let diagnostics = diagnostics_for_mode_value("managed");
        assert!(diagnostics.is_empty(), "the new validation must not inherit a prior scenario assignment");
        assert!(current_scenario_filter().is_none(), "validation leaves no scenario filter behind");
    }

    #[test]
    fn levenshtein_distance_identical_strings() {
        assert_eq!(levenshtein_distance("abc", "abc"), 0);
    }

    #[test]
    fn levenshtein_distance_empty_strings() {
        assert_eq!(levenshtein_distance("", ""), 0);
    }

    #[test]
    fn levenshtein_distance_one_empty() {
        assert_eq!(levenshtein_distance("abc", ""), 3);
        assert_eq!(levenshtein_distance("", "xyz"), 3);
    }

    #[test]
    fn levenshtein_distance_single_substitution() {
        assert_eq!(levenshtein_distance("cat", "bat"), 1);
    }

    #[test]
    fn levenshtein_distance_single_insertion() {
        assert_eq!(levenshtein_distance("abc", "abcd"), 1);
    }

    #[test]
    fn levenshtein_distance_single_deletion() {
        assert_eq!(levenshtein_distance("abcd", "abc"), 1);
    }

    #[test]
    fn levenshtein_distance_transposition() {
        assert_eq!(levenshtein_distance("ab", "ba"), 2);
    }

    #[test]
    fn levenshtein_distance_completely_different() {
        assert_eq!(levenshtein_distance("abc", "xyz"), 3);
    }

    #[test]
    fn find_similar_exact_match() {
        let known: HashSet<&str> = ["BucketName", "AccessControl"].into_iter().collect();
        assert_eq!(find_similar("BucketName", &known), Some("BucketName"));
    }

    #[test]
    fn find_similar_close_typo() {
        let known: HashSet<&str> = ["BucketName", "AccessControl"].into_iter().collect();
        let result = find_similar("Bucketame", &known);
        assert_eq!(result, Some("BucketName"));
    }

    #[test]
    fn find_similar_no_match() {
        let known: HashSet<&str> = ["BucketName", "AccessControl"].into_iter().collect();
        assert_eq!(find_similar("CompletelyDifferent", &known), None, "dissimilar name should not match");
    }

    #[test]
    fn find_similar_case_insensitive() {
        let known: HashSet<&str> = ["BucketName"].into_iter().collect();
        assert_eq!(find_similar("bucketname", &known), Some("BucketName"));
    }

    #[test]
    fn type_matches_string() {
        assert!(type_matches(&json!("hello"), &PropType::Single("string".into())));
        assert!(!type_matches(&json!(42), &PropType::Single("string".into())));
    }

    #[test]
    fn type_matches_integer() {
        assert!(type_matches(&json!(42), &PropType::Single("integer".into())));
        assert!(type_matches(&json!(42.0), &PropType::Single("integer".into())));
        assert!(!type_matches(&json!(42.5), &PropType::Single("integer".into())));
        assert!(!type_matches(&json!("42"), &PropType::Single("integer".into())));
    }

    #[test]
    fn type_matches_number() {
        assert!(type_matches(&json!(42), &PropType::Single("number".into())));
        assert!(type_matches(&json!(3.14), &PropType::Single("number".into())));
        assert!(!type_matches(&json!("3.14"), &PropType::Single("number".into())));
    }

    #[test]
    fn type_matches_boolean() {
        assert!(type_matches(&json!(true), &PropType::Single("boolean".into())));
        assert!(!type_matches(&json!("true"), &PropType::Single("boolean".into())));
    }

    #[test]
    fn type_matches_array() {
        assert!(type_matches(&json!([1, 2]), &PropType::Single("array".into())));
        assert!(!type_matches(&json!("[]"), &PropType::Single("array".into())));
    }

    #[test]
    fn type_matches_object() {
        assert!(type_matches(&json!({"a": 1}), &PropType::Single("object".into())));
        assert!(!type_matches(&json!("{}"), &PropType::Single("object".into())));
    }

    #[test]
    fn type_matches_null() {
        assert!(type_matches(&json!(null), &PropType::Single("null".into())));
        assert!(!type_matches(&json!("null"), &PropType::Single("null".into())));
    }

    #[test]
    fn type_matches_multi_with_null() {
        let pt = PropType::Multi(vec!["string".into(), "null".into()]);
        assert!(type_matches(&json!("hello"), &pt));
        assert!(type_matches(&json!(null), &pt));
        assert!(!type_matches(&json!(42), &pt));
    }

    #[test]
    fn type_matches_unknown_type_always_true() {
        assert!(type_matches(&json!("anything"), &PropType::Single("custom_type".into())));
    }

    #[test]
    fn enum_matches_exact() {
        assert!(enum_matches(&json!("a"), &[json!("a"), json!("b")]));
        assert!(!enum_matches(&json!("c"), &[json!("a"), json!("b")]));
    }

    #[test]
    fn enum_matches_coerced_number_to_string() {
        assert!(enum_matches(&json!("42"), &[json!(42)]));
    }

    #[test]
    fn enum_matches_empty_allowed() {
        assert!(!enum_matches(&json!("a"), &[]));
    }

    #[test]
    fn enum_matches_case_insensitive_any_casing() {
        let allowed = [json!("managed"), json!("unmanaged")];
        assert!(enum_matches_case_insensitive(&json!("managed"), &allowed));
        assert!(enum_matches_case_insensitive(&json!("MANAGED"), &allowed));
        assert!(enum_matches_case_insensitive(&json!("Unmanaged"), &allowed));
    }

    #[test]
    fn enum_matches_case_insensitive_rejects_unlisted_value() {
        let allowed = [json!("managed"), json!("unmanaged")];
        assert!(!enum_matches_case_insensitive(&json!("BOGUS"), &allowed));
    }

    #[test]
    fn enum_matches_case_insensitive_non_string_uses_exact_comparison() {
        assert!(enum_matches_case_insensitive(&json!(42), &[json!(42)]));
        assert!(!enum_matches_case_insensitive(&json!(43), &[json!(42)]));
    }

    fn store_with_case_insensitive_mode_enum() -> CompiledSchemaStore {
        let mode =
            PropSchema { enum_case_insensitive: vec![json!("managed"), json!("unmanaged")], ..Default::default() };
        let mut properties = HashMap::new();
        properties.insert("Mode".to_string(), mode);
        let mut store = CompiledSchemaStore::new();
        store.insert_schema(CompiledSchema {
            type_name: "AWS::Fake::Type".to_string(),
            properties,
            ..Default::default()
        });
        store
    }

    fn diagnostics_for_mode_value(mode_value: &str) -> Vec<Diagnostic> {
        let template = format!(
            r#"{{"Resources":{{"Widget":{{"Type":"AWS::Fake::Type","Properties":{{"Mode":"{}"}}}}}}}}"#,
            mode_value
        );
        let model = Arc::new(SemanticModel::from_bytes(template.as_bytes()).expect("template parses"));
        validate_all_resources(&store_with_case_insensitive_mode_enum(), &model, None)
    }

    #[test]
    fn case_insensitive_enum_accepts_any_casing_of_allowed_value() {
        for accepted in ["managed", "MANAGED", "Unmanaged"] {
            let w3030: Vec<Diagnostic> =
                diagnostics_for_mode_value(accepted).into_iter().filter(|d| d.rule_id == "W3030").collect();
            assert!(w3030.is_empty(), "'{accepted}' must not fire W3030, got: {w3030:?}");
        }
    }

    #[test]
    fn case_insensitive_enum_flags_unlisted_value_with_marked_message() {
        let diags = diagnostics_for_mode_value("BOGUS");
        let w3030 = diags.iter().find(|d| d.rule_id == "W3030").expect("W3030 fires for a value not in the enum");
        assert_eq!(w3030.severity, rules::Severity::Warn);
        assert_eq!(w3030.property_path.as_deref(), Some("Properties.Mode"));
        assert_eq!(w3030.message, "'BOGUS' is not one of ['managed', 'unmanaged'] (case-insensitive)");
    }

    /// A store holding one schema compiled the way the build pipeline compiles
    /// bundled schemas, so its conditionals use standard schema rules plus any
    /// semantic overrides or dedicated-rule exclusions.
    fn store_with_bundled_schema(type_name: &str, raw_schema: serde_json::Value) -> CompiledSchemaStore {
        let mut store = CompiledSchemaStore::new();
        store.insert_schema(compile_schema_with(type_name, &raw_schema, RefSiblings::Ignore).into());
        store
    }

    fn exclusive_list_item_schema() -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {"Left": {"type": "string"}, "Right": {"type": "string"}},
            "requiredXor": ["Left", "Right"]
        })
    }

    fn list_item_exclusive_group_findings(
        item_schema: serde_json::Value,
        rows: serde_json::Value,
    ) -> Vec<(String, HashMap<String, bool>)> {
        let store = store_with_bundled_schema(
            "AWS::Example::List",
            json!({"properties": {"Rows": {"type": "array", "items": item_schema}}}),
        );
        let template = json!({
            "Parameters": {"Mode": {"Type":"String", "AllowedValues":["on","off"]}},
            "Conditions": {"Include": {"Fn::Equals":[{"Ref":"Mode"}, "on"]}},
            "Resources": {"Table": {"Type":"AWS::Example::List", "Properties": {"Rows": rows}}}
        });
        let mut findings: Vec<_> = diagnostics_for_template(&store, template)
            .into_iter()
            .filter(|finding| finding.rule_id == "F3014")
            .map(|finding| (finding.property_path.unwrap(), finding.condition_scenario.unwrap_or_default()))
            .collect();
        findings.sort_by(|first, second| first.0.cmp(&second.0));
        findings
    }

    #[test]
    fn conditional_list_item_exclusive_groups_distinguish_empty_objects_from_absent_items() {
        let rows = json!({"Fn::If": ["Include", [
            {}, {"Left":"one"}, {"Left":"one","Right":"two"}, {"Ref":"AWS::NoValue"}
        ], []]});
        let scenario = HashMap::from([("Include".to_owned(), true)]);
        assert_eq!(
            list_item_exclusive_group_findings(exclusive_list_item_schema(), rows),
            [("Properties.Rows.0".to_string(), scenario.clone()), ("Properties.Rows.2".to_string(), scenario)]
        );
    }

    #[test]
    fn list_item_exclusive_groups_allow_each_condition_branch_to_choose_a_different_key() {
        let rows = json!([{"Fn::If": ["Include", {"Left":"one"}, {"Right":"two"}]}]);
        assert!(list_item_exclusive_group_findings(exclusive_list_item_schema(), rows).is_empty());
    }

    #[test]
    fn list_item_exclusive_groups_report_the_full_index_path_inside_nested_conditional_lists() {
        let item_schema = json!({"type": "object", "properties": {
            "Entries": {"type": "array", "items": exclusive_list_item_schema()}
        }});
        let rows = json!({"Fn::If": ["Include", [
            {"Entries": [{"Left":"one"}]}, {"Entries": [{"Left":"first"}, {}]}
        ], [{"Entries": [{"Right":"two"}]}]]});
        assert_eq!(
            list_item_exclusive_group_findings(item_schema, rows),
            [("Properties.Rows.1.Entries.1".to_string(), HashMap::from([("Include".to_owned(), true)]))]
        );
    }

    fn diagnostics_for_template(store: &CompiledSchemaStore, template: serde_json::Value) -> Vec<Diagnostic> {
        let model = Arc::new(SemanticModel::from_bytes(template.to_string().as_bytes()).expect("template parses"));
        validate_all_resources(store, &model, None)
    }

    #[test]
    fn targeted_extension_owner_controls_diagnostic_cardinality() {
        let base_schema = |all_matches| {
            json!({
                "typeName": "AWS::Test::Owned",
                "properties": {
                    "First": { "type": "string" },
                    "Second": { "type": "string" }
                },
                "allOf": [{
                    "required": ["First", "Second"],
                    (DIAGNOSTIC_RULE): {
                        "ruleId": "E3615",
                        "allMatches": all_matches
                    }
                }]
            })
        };
        let template = json!({
            "Resources": { "R": { "Type": "AWS::Test::Owned", "Properties": {} } }
        });

        let one = diagnostics_for_template(
            &store_with_bundled_schema("AWS::Test::Owned", base_schema(false)),
            template.clone(),
        );
        assert_eq!(one.iter().filter(|diagnostic| diagnostic.rule_id == "E3615").count(), 1, "{one:?}");

        let all = diagnostics_for_template(&store_with_bundled_schema("AWS::Test::Owned", base_schema(true)), template);
        assert_eq!(all.iter().filter(|diagnostic| diagnostic.rule_id == "E3615").count(), 2, "{all:?}");
        assert!(all.iter().all(|diagnostic| diagnostic.rule_id != "F3003"), "{all:?}");
    }

    #[test]
    fn nested_targeted_extension_reports_its_owner() {
        let schema = json!({
            "typeName": "AWS::Test::NestedOwned",
            "properties": {
                "Containers": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "Logging": {
                                "type": "object",
                                "properties": { "Driver": { "type": "string" } },
                                "allOf": [{
                                    "if": { "properties": { "Driver": { "const": "awslogs" } } },
                                    "then": { "required": ["Options"] },
                                    (DIAGNOSTIC_RULE): {
                                        "ruleId": "E3046",
                                        "allMatches": true
                                    }
                                }]
                            }
                        }
                    }
                }
            }
        });
        let template = json!({
            "Resources": {
                "R": {
                    "Type": "AWS::Test::NestedOwned",
                    "Properties": { "Containers": [{ "Logging": { "Driver": "awslogs" } }] }
                }
            }
        });

        let diagnostics =
            diagnostics_for_template(&store_with_bundled_schema("AWS::Test::NestedOwned", schema), template);

        assert!(
            diagnostics.iter().any(|diagnostic| {
                diagnostic.rule_id == "E3046"
                    && diagnostic.property_path.as_deref() == Some("Properties.Containers.0.Logging")
            }),
            "{diagnostics:?}"
        );
        assert!(diagnostics.iter().all(|diagnostic| diagnostic.rule_id != "F3003"), "{diagnostics:?}");
    }

    fn findings_by_resource(diagnostics: &[Diagnostic], rule_id: &str) -> Vec<(String, String)> {
        let mut findings: Vec<(String, String)> = diagnostics
            .iter()
            .filter(|d| d.rule_id == rule_id)
            .map(|d| (d.resource_logical_id().unwrap_or("").to_string(), d.message.clone()))
            .collect();
        findings.sort();
        findings
    }

    const COGNITO_PREFIX_PATTERN: &str = "^[a-z0-9](?:[a-z0-9\\-]{0,61}[a-z0-9])?$";
    const COGNITO_CUSTOM_DOMAIN_PATTERN: &str =
        "^[a-z0-9](?:[a-z0-9\\-]*[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9\\-]*[a-z0-9])?)+$";

    fn cognito_user_pool_domain_schema() -> serde_json::Value {
        json!({
            "typeName": "AWS::Cognito::UserPoolDomain",
            "properties": {
                "Domain": { "type": "string", "minLength": 1, "maxLength": 63 },
                "UserPoolId": { "type": "string" },
                "CustomDomainConfig": { "type": "object", "properties": { "CertificateArn": { "type": "string" } } }
            },
            "allOf": [
                {
                    "if": { "required": ["CustomDomainConfig"] },
                    "then": { "properties": { "Domain": { "pattern": COGNITO_CUSTOM_DOMAIN_PATTERN } } }
                },
                {
                    "if": { "not": { "required": ["CustomDomainConfig"] } },
                    "then": { "properties": { "Domain": { "pattern": COGNITO_PREFIX_PATTERN } } }
                }
            ]
        })
    }

    fn user_pool_domain(domain: &str, custom_domain_config: Option<serde_json::Value>) -> serde_json::Value {
        let mut properties = json!({ "UserPoolId": "us-east-1_example", "Domain": domain });
        if let Some(config) = custom_domain_config {
            properties["CustomDomainConfig"] = config;
        }
        json!({ "Type": "AWS::Cognito::UserPoolDomain", "Properties": properties })
    }

    #[test]
    fn negated_condition_selects_the_domain_prefix_pattern_only_without_a_custom_domain() {
        let certificate = json!({ "CertificateArn": "arn:aws:acm:us-east-1:123456789012:certificate/abc" });
        let conditional_certificate = json!({ "Fn::If": ["UseCustomDomain", certificate, { "Ref": "AWS::NoValue" }] });
        let template = json!({
            "Conditions": { "UseCustomDomain": { "Fn::Equals": [{ "Ref": "AWS::Region" }, "us-east-1"] } },
            "Resources": {
                "PrefixLeadingHyphen": user_pool_domain("-myprefix", None),
                "PrefixValid": user_pool_domain("my-prefix1", None),
                "CustomWithoutDots": user_pool_domain("nodots", Some(certificate.clone())),
                "CustomValid": user_pool_domain("auth.example.com", Some(certificate.clone())),
                "ConditionalWithMatchingDomain": {
                    "Type": "AWS::Cognito::UserPoolDomain",
                    "Properties": {
                        "UserPoolId": "us-east-1_example",
                        "Domain": { "Fn::If": ["UseCustomDomain", "login.example.com", "login-prefix"] },
                        "CustomDomainConfig": conditional_certificate
                    }
                },
                "ConditionalWithFixedDomain": user_pool_domain("id.example.com", Some(conditional_certificate))
            }
        });
        let diagnostics = diagnostics_for_template(
            &store_with_bundled_schema("AWS::Cognito::UserPoolDomain", cognito_user_pool_domain_schema()),
            template,
        );

        assert_eq!(
            findings_by_resource(&diagnostics, "E3031"),
            vec![
                (
                    "ConditionalWithFixedDomain".to_string(),
                    format!("'id.example.com' does not match pattern '{COGNITO_PREFIX_PATTERN}'")
                ),
                (
                    "CustomWithoutDots".to_string(),
                    format!("'nodots' does not match pattern '{COGNITO_CUSTOM_DOMAIN_PATTERN}'")
                ),
                (
                    "PrefixLeadingHyphen".to_string(),
                    format!("'-myprefix' does not match pattern '{COGNITO_PREFIX_PATTERN}'")
                ),
            ],
            "each branch applies its own pattern; a conditional custom domain config is decided per world, so a \
             fixed domain name is checked as a prefix in the world without it while a matching conditional domain passes"
        );
        let fixed_domain_finding = diagnostics
            .iter()
            .find(|d| d.rule_id == "E3031" && d.resource_logical_id() == Some("ConditionalWithFixedDomain"))
            .expect("the fixed domain is reported in the world without a custom domain");
        assert_eq!(
            fixed_domain_finding.condition_scenario,
            Some(HashMap::from([("UseCustomDomain".to_string(), false)]))
        );
        assert_eq!(fixed_domain_finding.severity, rules::Severity::Error);
        assert_eq!(fixed_domain_finding.property_path.as_deref(), Some("Properties.Domain"));
    }

    fn lambda_function_schema() -> serde_json::Value {
        json!({
            "typeName": "AWS::Lambda::Function",
            "properties": {
                "Timeout": { "type": "integer", "minimum": 1, "maximum": 5400 },
                "CapacityProviderConfig": { "type": "object", "properties": { "CapacityProviderArn": { "type": "string" } } }
            }
        })
    }

    #[test]
    fn lambda_and_sam_timeouts_above_1800_are_reported_only_without_a_capacity_provider() {
        let template = json!({
            "Transform": "AWS::Serverless-2016-10-31",
            "Parameters": { "FunctionTimeout": { "Type": "Number" } },
            "Resources": {
                "LambdaTooLong": { "Type": "AWS::Lambda::Function", "Properties": { "Timeout": 1801 } },
                "LambdaAtTheLimit": { "Type": "AWS::Lambda::Function", "Properties": { "Timeout": 1800 } },
                "LambdaAboveTheOldLimit": { "Type": "AWS::Lambda::Function", "Properties": { "Timeout": 901 } },
                "LambdaManagedInstances": {
                    "Type": "AWS::Lambda::Function",
                    "Properties": { "Timeout": 5400, "CapacityProviderConfig": { "CapacityProviderArn": "arn:aws:lambda:us-east-1:123456789012:capacity-provider/x" } }
                },
                "LambdaUnresolved": {
                    "Type": "AWS::Lambda::Function",
                    "Properties": { "Timeout": { "Ref": "FunctionTimeout" } }
                },
                "SamTooLong": { "Type": "AWS::Serverless::Function", "Properties": { "Timeout": 1801 } },
                "SamAtTheLimit": { "Type": "AWS::Serverless::Function", "Properties": { "Timeout": 1800 } },
                "SamAboveTheOldLimit": { "Type": "AWS::Serverless::Function", "Properties": { "Timeout": 901 } },
                "SamManagedInstances": {
                    "Type": "AWS::Serverless::Function",
                    "Properties": { "Timeout": 5400, "CapacityProviderConfig": { "Arn": "arn:aws:lambda:us-east-1:123456789012:capacity-provider/x" } }
                },
                "SamUnresolved": {
                    "Type": "AWS::Serverless::Function",
                    "Properties": { "Timeout": { "Ref": "FunctionTimeout" } }
                }
            }
        });
        let diagnostics = diagnostics_for_template(
            &store_with_bundled_schema("AWS::Lambda::Function", lambda_function_schema()),
            template,
        );

        assert_eq!(
            findings_by_resource(&diagnostics, "E3717"),
            vec![
                (
                    "LambdaTooLong".to_string(),
                    "1801 exceeds maximum 1800 for a function without CapacityProviderConfig".to_string()
                ),
                (
                    "SamTooLong".to_string(),
                    "1801 exceeds maximum 1800 for a function without CapacityProviderConfig".to_string()
                ),
            ]
        );
        assert!(
            diagnostics.iter().filter(|diagnostic| diagnostic.rule_id == "E3717").all(|diagnostic| {
                diagnostic.severity == rules::Severity::Error
                    && diagnostic.property_path.as_deref() == Some("Properties.Timeout")
            }),
            "timeout findings use the registered severity and point to Timeout: {diagnostics:?}"
        );
        assert!(
            diagnostics.iter().all(|diagnostic| diagnostic.rule_id != "F3034"),
            "the unconditional 5400 bound is not exceeded, so no Fatal bound finding: {diagnostics:?}"
        );
    }

    #[test]
    fn conditional_capacity_provider_presence_selects_the_timeout_limit_per_world() {
        let managed_instances_config =
            json!({ "CapacityProviderArn": "arn:aws:lambda:us-east-1:123456789012:capacity-provider/x" });
        let conditional_config =
            json!({ "Fn::If": ["UseManagedInstances", managed_instances_config, { "Ref": "AWS::NoValue" }] });
        let template = json!({
            "Transform": "AWS::Serverless-2016-10-31",
            "Conditions": {
                "UseManagedInstances": { "Fn::Equals": [{ "Ref": "AWS::Region" }, "us-east-1"] }
            },
            "Resources": {
                "ConditionalLambda": {
                    "Type": "AWS::Lambda::Function",
                    "Properties": { "Timeout": 3600, "CapacityProviderConfig": conditional_config.clone() }
                },
                "ConditionalSam": {
                    "Type": "AWS::Serverless::Function",
                    "Properties": { "Timeout": 3600, "CapacityProviderConfig": conditional_config }
                }
            }
        });
        let diagnostics = diagnostics_for_template(
            &store_with_bundled_schema("AWS::Lambda::Function", lambda_function_schema()),
            template,
        );
        let timeout_findings: Vec<&Diagnostic> =
            diagnostics.iter().filter(|diagnostic| diagnostic.rule_id == "E3717").collect();

        assert_eq!(timeout_findings.len(), 2, "one absent-capacity-provider world per function: {diagnostics:?}");
        assert!(timeout_findings.iter().all(|diagnostic| {
            diagnostic.condition_scenario == Some(HashMap::from([("UseManagedInstances".to_string(), false)]))
        }));
    }

    fn network_interface_schema_with_value_qualified_exclusion() -> serde_json::Value {
        json!({
            "typeName": "AWS::Test::NetworkInterface",
            "properties": {
                "Ipv6AddressCount": { "type": "integer" },
                "Ipv6Addresses": { "type": "array", "items": { "type": "string" } }
            },
            "allOf": [{
                "not": {
                    "properties": {
                        "Ipv6AddressCount": { "minimum": 1, "type": "integer" },
                        "Ipv6Addresses": { "minItems": 1, "type": "array" }
                    },
                    "required": ["Ipv6AddressCount", "Ipv6Addresses"]
                }
            }]
        })
    }

    #[test]
    fn negated_property_pair_reports_only_when_both_value_guards_match() {
        let template = json!({
            "Resources": {
                "Violating": {
                    "Type": "AWS::Test::NetworkInterface",
                    "Properties": { "Ipv6AddressCount": 1, "Ipv6Addresses": ["2001:db8::1"] }
                },
                "ZeroCount": {
                    "Type": "AWS::Test::NetworkInterface",
                    "Properties": { "Ipv6AddressCount": 0, "Ipv6Addresses": ["2001:db8::1"] }
                },
                "EmptyAddresses": {
                    "Type": "AWS::Test::NetworkInterface",
                    "Properties": { "Ipv6AddressCount": 1, "Ipv6Addresses": [] }
                },
                "CountOnly": {
                    "Type": "AWS::Test::NetworkInterface",
                    "Properties": { "Ipv6AddressCount": 1 }
                },
                "AddressesOnly": {
                    "Type": "AWS::Test::NetworkInterface",
                    "Properties": { "Ipv6Addresses": ["2001:db8::1"] }
                }
            }
        });
        let diagnostics = diagnostics_for_template(
            &store_with_bundled_schema(
                "AWS::Test::NetworkInterface",
                network_interface_schema_with_value_qualified_exclusion(),
            ),
            template,
        );
        let mut exclusions: Vec<(&str, &str)> = diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.rule_id == "F3020")
            .map(|diagnostic| {
                (diagnostic.resource_logical_id().unwrap_or(""), diagnostic.property_path.as_deref().unwrap_or(""))
            })
            .collect();
        exclusions.sort_unstable();

        assert_eq!(
            exclusions,
            vec![("Violating", "Properties.Ipv6AddressCount"), ("Violating", "Properties.Ipv6Addresses")]
        );
    }

    fn load_balancer_schema_with_dependency_under_exclusive_condition() -> serde_json::Value {
        json!({
            "typeName": "AWS::Test::LoadBalancer",
            "properties": {
                "Type": { "type": "string" },
                "Subnets": { "type": "array", "items": { "type": "string" } },
                "SecurityGroups": { "type": "array", "items": { "type": "string" } }
            },
            "allOf": [
                {
                    "if": { "oneOf": [
                        { "properties": { "Type": { "const": "application" } }, "required": ["Type"] },
                        { "properties": { "Type": false } }
                    ] },
                    "then": { "dependentRequired": { "Subnets": ["SecurityGroups"] } }
                }
            ]
        })
    }

    #[test]
    fn exclusive_condition_with_an_absent_property_branch_matches_default_and_explicit_application_types() {
        let template = json!({
            "Resources": {
                "DefaultType": { "Type": "AWS::Test::LoadBalancer", "Properties": { "Subnets": ["subnet-a"] } },
                "Application": { "Type": "AWS::Test::LoadBalancer", "Properties": { "Type": "application", "Subnets": ["subnet-a"] } },
                "Network": { "Type": "AWS::Test::LoadBalancer", "Properties": { "Type": "network", "Subnets": ["subnet-a"] } }
            }
        });
        let store = store_with_bundled_schema(
            "AWS::Test::LoadBalancer",
            load_balancer_schema_with_dependency_under_exclusive_condition(),
        );
        let diagnostics = diagnostics_for_template(&store, template);

        let dependency_findings: Vec<&str> = {
            let mut resources: Vec<&str> =
                diagnostics.iter().filter(|d| d.rule_id == "F3021").filter_map(|d| d.resource_logical_id()).collect();
            resources.sort();
            resources
        };
        assert_eq!(dependency_findings, vec!["Application", "DefaultType"], "{diagnostics:?}");
    }

    #[test]
    fn whole_properties_key_scenarios_remain_separate_when_the_schema_selector_is_absent() {
        let template = json!({
            "Conditions": {
                "IncludeSecurityGroups": { "Fn::Equals": [{ "Ref": "AWS::Region" }, "us-east-1"] }
            },
            "Resources": {
                "ConditionalKeys": {
                    "Type": "AWS::Test::LoadBalancer",
                    "Properties": {
                        "Fn::If": [
                            "IncludeSecurityGroups",
                            { "Subnets": ["subnet-a"], "SecurityGroups": ["sg-a"] },
                            { "Subnets": ["subnet-a"] }
                        ]
                    }
                }
            }
        });
        let store = store_with_bundled_schema(
            "AWS::Test::LoadBalancer",
            load_balancer_schema_with_dependency_under_exclusive_condition(),
        );
        let diagnostics = diagnostics_for_template(&store, template);
        let dependency_findings: Vec<&Diagnostic> = diagnostics.iter().filter(|d| d.rule_id == "F3021").collect();

        assert_eq!(dependency_findings.len(), 1, "{diagnostics:?}");
        assert_eq!(dependency_findings[0].resource_logical_id(), Some("ConditionalKeys"));
        assert_eq!(
            dependency_findings[0].condition_scenario,
            Some(HashMap::from([("IncludeSecurityGroups".to_string(), false)]))
        );
    }

    #[test]
    fn unmanaged_batch_compute_environments_require_present_nonempty_service_roles() {
        let template = json!({
            "Resources": {
                "MissingServiceRole": {
                    "Type": "AWS::Batch::ComputeEnvironment",
                    "Properties": { "Type": "UNMANAGED" }
                },
                "EmptyServiceRole": {
                    "Type": "AWS::Batch::ComputeEnvironment",
                    "Properties": { "Type": "unmanaged", "ServiceRole": "" }
                },
                "RoleName": {
                    "Type": "AWS::Batch::ComputeEnvironment",
                    "Properties": { "Type": "Unmanaged", "ServiceRole": "batchServiceRole" }
                },
                "RoleArn": {
                    "Type": "AWS::Batch::ComputeEnvironment",
                    "Properties": {
                        "Type": "UNMANAGED",
                        "ServiceRole": "arn:aws:iam::123456789012:role/batchServiceRole"
                    }
                },
                "ManagedWithoutRole": {
                    "Type": "AWS::Batch::ComputeEnvironment",
                    "Properties": { "Type": "MANAGED" }
                }
            }
        });
        let diagnostics = diagnostics_for_template(&CompiledSchemaStore::new(), template);

        assert_eq!(
            findings_by_resource(&diagnostics, "F3003"),
            vec![(
                "MissingServiceRole".to_string(),
                "'ServiceRole' is a required property for an unmanaged compute environment".to_string()
            )]
        );
        assert_eq!(
            findings_by_resource(&diagnostics, "F3033"),
            vec![(
                "EmptyServiceRole".to_string(),
                "String length 0 is below minimum 1 for an unmanaged compute environment".to_string()
            )]
        );
        assert!(
            diagnostics
                .iter()
                .filter(|diagnostic| matches!(diagnostic.rule_id.as_str(), "F3003" | "F3033"))
                .all(|diagnostic| diagnostic.severity == rules::Severity::Fatal),
            "provider-schema violations remain Fatal: {diagnostics:?}"
        );
    }

    #[test]
    fn batch_service_role_conditionals_report_only_the_reachable_unmanaged_worlds() {
        let template = json!({
            "Conditions": {
                "UseUnmanaged": { "Fn::Equals": [{ "Ref": "AWS::Region" }, "us-east-1"] },
                "IncludeRole": { "Fn::Equals": [{ "Ref": "AWS::Region" }, "us-west-2"] },
                "UseEmptyRole": { "Fn::Equals": [{ "Ref": "AWS::Region" }, "eu-west-1"] }
            },
            "Resources": {
                "ConditionalType": {
                    "Type": "AWS::Batch::ComputeEnvironment",
                    "Properties": {
                        "Type": { "Fn::If": ["UseUnmanaged", "UNMANAGED", "MANAGED"] }
                    }
                },
                "ConditionalPresence": {
                    "Type": "AWS::Batch::ComputeEnvironment",
                    "Properties": {
                        "Type": "UNMANAGED",
                        "ServiceRole": {
                            "Fn::If": ["IncludeRole", "batchServiceRole", { "Ref": "AWS::NoValue" }]
                        }
                    }
                },
                "ConditionalValue": {
                    "Type": "AWS::Batch::ComputeEnvironment",
                    "Properties": {
                        "Type": "UNMANAGED",
                        "ServiceRole": { "Fn::If": ["UseEmptyRole", "", "batchServiceRole"] }
                    }
                },
                "WholeProperties": {
                    "Type": "AWS::Batch::ComputeEnvironment",
                    "Properties": {
                        "Fn::If": [
                            "UseUnmanaged",
                            { "Type": "UNMANAGED" },
                            { "Type": "MANAGED" }
                        ]
                    }
                },
                "ManagedBranchOnlyRole": {
                    "Type": "AWS::Batch::ComputeEnvironment",
                    "Properties": {
                        "Fn::If": [
                            "UseUnmanaged",
                            { "Type": "UNMANAGED" },
                            { "Type": "MANAGED", "ServiceRole": "batchServiceRole" }
                        ]
                    }
                },
                "UnmanagedBranchRole": {
                    "Type": "AWS::Batch::ComputeEnvironment",
                    "Properties": {
                        "Fn::If": [
                            "UseUnmanaged",
                            { "Type": "unmanaged", "ServiceRole": "batchServiceRole" },
                            { "Type": "managed" }
                        ]
                    }
                }
            }
        });
        let diagnostics = diagnostics_for_template(&CompiledSchemaStore::new(), template);
        let conditional_findings: Vec<&Diagnostic> =
            diagnostics.iter().filter(|diagnostic| matches!(diagnostic.rule_id.as_str(), "F3003" | "F3033")).collect();

        assert_eq!(conditional_findings.len(), 5, "{conditional_findings:?}");
        for (resource, rule_id, condition, value) in [
            ("ConditionalType", "F3003", "UseUnmanaged", true),
            ("ConditionalPresence", "F3003", "IncludeRole", false),
            ("ConditionalValue", "F3033", "UseEmptyRole", true),
            ("WholeProperties", "F3003", "UseUnmanaged", true),
            ("ManagedBranchOnlyRole", "F3003", "UseUnmanaged", true),
        ] {
            let finding = conditional_findings
                .iter()
                .find(|diagnostic| diagnostic.rule_id == rule_id && diagnostic.resource_logical_id() == Some(resource))
                .unwrap_or_else(|| panic!("missing {rule_id} for {resource}: {conditional_findings:?}"));
            assert_eq!(
                finding.condition_scenario,
                Some(HashMap::from([(condition.to_string(), value)])),
                "{resource} must identify only its violating world"
            );
        }
        assert!(
            conditional_findings
                .iter()
                .all(|diagnostic| diagnostic.resource_logical_id() != Some("UnmanagedBranchRole")),
            "a role present in the unmanaged branch must satisfy the conditional requirement: {conditional_findings:?}"
        );
    }

    fn generic_conditional_constraint_schema() -> serde_json::Value {
        json!({
            "typeName": "AWS::Test::ConditionalConstraints",
            "properties": {
                "Mode": { "type": "string" },
                "RequiredName": { "type": "string" },
                "Forbidden": { "type": "string" },
                "Entries": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": { "Code": { "type": "string" } }
                    }
                }
            },
            "allOf": [{
                "if": {
                    "properties": { "Mode": { "const": "strict" } },
                    "required": ["Mode"]
                },
                "then": {
                    "required": ["RequiredName"],
                    "properties": {
                        "Forbidden": { "not": { "enum": ["blocked"] } },
                        "Entries": {
                            "minItems": 1,
                            "maxItems": 2,
                            "uniqueItems": true,
                            "items": {
                                "required": ["Code"],
                                "additionalProperties": false,
                                "properties": {
                                    "Code": {
                                        "enum": ["ok-one", "ok-two"],
                                        "pattern": "^ok-"
                                    },
                                    "Selector": { "type": "string" },
                                    "Value": { "type": "string" }
                                },
                                "allOf": [{
                                    "if": {
                                        "properties": { "Selector": { "const": "then" } },
                                        "required": ["Selector"]
                                    },
                                    "then": { "properties": { "Value": { "enum": ["then-value"] } } },
                                    "else": { "properties": { "Value": { "enum": ["else-value"] } } }
                                }]
                            }
                        }
                    }
                }
            }]
        })
    }

    fn conditional_constraint_resource(properties: serde_json::Value) -> serde_json::Value {
        json!({ "Type": "AWS::Test::ConditionalConstraints", "Properties": properties })
    }

    #[test]
    fn bundled_conditional_branches_enforce_standard_constraints_only_when_active() {
        let template = json!({
            "Parameters": {
                "DynamicCode": { "Type": "String" },
                "NestedSelector": { "Type": "String" }
            },
            "Resources": {
                "MissingRequired": conditional_constraint_resource(json!({
                    "Mode": "strict", "Forbidden": "allowed", "Entries": [{ "Code": "ok-one" }]
                })),
                "TooFew": conditional_constraint_resource(json!({
                    "Mode": "strict", "RequiredName": "name", "Forbidden": "allowed", "Entries": []
                })),
                "TooMany": conditional_constraint_resource(json!({
                    "Mode": "strict", "RequiredName": "name", "Forbidden": "allowed",
                    "Entries": [{ "Code": "ok-one" }, { "Code": "ok-two" }, { "Code": "ok-one" }]
                })),
                "Duplicate": conditional_constraint_resource(json!({
                    "Mode": "strict", "RequiredName": "name", "Forbidden": "allowed",
                    "Entries": [{ "Code": "ok-one" }, { "Code": "ok-one" }]
                })),
                "ForbiddenValue": conditional_constraint_resource(json!({
                    "Mode": "strict", "RequiredName": "name", "Forbidden": "blocked",
                    "Entries": [{ "Code": "ok-one" }]
                })),
                "NestedPattern": conditional_constraint_resource(json!({
                    "Mode": "strict", "RequiredName": "name", "Forbidden": "allowed",
                    "Entries": [{ "Code": "invalid" }]
                })),
                "NestedEnum": conditional_constraint_resource(json!({
                    "Mode": "strict", "RequiredName": "name", "Forbidden": "allowed",
                    "Entries": [{ "Code": "ok-three" }]
                })),
                "NestedRequired": conditional_constraint_resource(json!({
                    "Mode": "strict", "RequiredName": "name", "Forbidden": "allowed", "Entries": [{}]
                })),
                "NestedAdditional": conditional_constraint_resource(json!({
                    "Mode": "strict", "RequiredName": "name", "Forbidden": "allowed",
                    "Entries": [{ "Code": "ok-one", "Unexpected": true }]
                })),
                "MinimumBoundary": conditional_constraint_resource(json!({
                    "Mode": "strict", "RequiredName": "name", "Forbidden": "allowed",
                    "Entries": [{ "Code": "ok-one" }]
                })),
                "MaximumBoundary": conditional_constraint_resource(json!({
                    "Mode": "strict", "RequiredName": "name", "Forbidden": "allowed",
                    "Entries": [{ "Code": "ok-one" }, { "Code": "ok-two" }]
                })),
                "MixedUnresolvedPattern": conditional_constraint_resource(json!({
                    "Mode": "strict", "RequiredName": "name", "Forbidden": "allowed",
                    "Entries": [{ "Code": { "Ref": "DynamicCode" } }, { "Code": "invalid" }]
                })),
                "KnownDuplicateWithUnresolved": conditional_constraint_resource(json!({
                    "Mode": "strict", "RequiredName": "name", "Forbidden": "allowed",
                    "Entries": [
                        { "Code": "ok-one" },
                        { "Code": "ok-one" },
                        { "Code": { "Ref": "DynamicCode" } }
                    ]
                })),
                "UnresolvedOnly": conditional_constraint_resource(json!({
                    "Mode": "strict", "RequiredName": "name", "Forbidden": "allowed",
                    "Entries": [{ "Code": { "Ref": "DynamicCode" } }]
                })),
                "UnresolvedNestedSelector": conditional_constraint_resource(json!({
                    "Mode": "strict", "RequiredName": "name", "Forbidden": "allowed",
                    "Entries": [{
                        "Code": "ok-one",
                        "Selector": { "Ref": "NestedSelector" },
                        "Value": "neither-branch"
                    }]
                })),
                "ProvenElseViolation": conditional_constraint_resource(json!({
                    "Mode": "strict", "RequiredName": "name", "Forbidden": "allowed",
                    "Entries": [{ "Code": "ok-one", "Selector": "else", "Value": "then-value" }]
                })),
                "InactiveBranch": conditional_constraint_resource(json!({
                    "Mode": "relaxed", "Forbidden": "blocked", "Entries": []
                }))
            }
        });
        let diagnostics = diagnostics_for_template(
            &store_with_bundled_schema("AWS::Test::ConditionalConstraints", generic_conditional_constraint_schema()),
            template,
        );

        for (resource, rule_id, property_path) in [
            ("MissingRequired", "F3003", "Properties"),
            ("TooFew", "F3032", "Properties.Entries"),
            ("TooMany", "F3032", "Properties.Entries"),
            ("Duplicate", "F3037", "Properties.Entries"),
            ("ForbiddenValue", "F3030", "Properties.Forbidden"),
            ("NestedPattern", "F3031", "Properties.Entries.0.Code"),
            ("NestedEnum", "W3030", "Properties.Entries.0.Code"),
            ("ProvenElseViolation", "W3030", "Properties.Entries.0.Value"),
            ("NestedRequired", "F3003", "Properties.Entries.0"),
            ("NestedAdditional", "F3002", "Properties.Entries.0.Unexpected"),
            ("MixedUnresolvedPattern", "F3031", "Properties.Entries.1.Code"),
            ("KnownDuplicateWithUnresolved", "F3037", "Properties.Entries"),
        ] {
            assert!(
                diagnostics.iter().any(|diagnostic| {
                    diagnostic.rule_id == rule_id
                        && diagnostic.resource_logical_id() == Some(resource)
                        && diagnostic.property_path.as_deref() == Some(property_path)
                        && diagnostic.location.is_some()
                }),
                "missing {rule_id} at {property_path} for {resource}: {diagnostics:?}"
            );
        }

        let standard_conditional_rules = [
            "F3002", "F3003", "F3014", "F3017", "F3018", "F3020", "F3021", "F3030", "F3031", "F3032", "F3033", "F3034",
            "F3037", "F3058", "W3030",
        ];
        for resource in
            ["MinimumBoundary", "MaximumBoundary", "UnresolvedOnly", "UnresolvedNestedSelector", "InactiveBranch"]
        {
            assert!(
                diagnostics.iter().all(|diagnostic| {
                    diagnostic.resource_logical_id() != Some(resource)
                        || !standard_conditional_rules.contains(&diagnostic.rule_id.as_str())
                }),
                "{resource} must satisfy the selected branch: {diagnostics:?}"
            );
        }
    }

    #[test]
    fn direct_nested_bundled_conditionals_enforce_selected_branches() {
        let schema = json!({
            "typeName": "AWS::Test::NestedConditional",
            "properties": {
                "Config": {
                    "type": "object",
                    "properties": {
                        "Mode": { "type": "string" },
                        "Limit": { "type": "integer" }
                    },
                    "if": {
                        "properties": { "Mode": { "const": "strict" } },
                        "required": ["Mode"]
                    },
                    "then": {
                        "required": ["Limit"],
                        "properties": { "Limit": { "maximum": 1 } }
                    }
                }
            }
        });
        let template = json!({
            "Parameters": { "Mode": { "Type": "String" } },
            "Conditions": { "UseStrict": { "Fn::Equals": [{ "Ref": "AWS::Region" }, "us-east-1"] } },
            "Resources": {
                "Missing": {
                    "Type": "AWS::Test::NestedConditional",
                    "Properties": { "Config": { "Mode": "strict" } }
                },
                "TooHigh": {
                    "Type": "AWS::Test::NestedConditional",
                    "Properties": { "Config": { "Mode": "strict", "Limit": 2 } }
                },
                "Valid": {
                    "Type": "AWS::Test::NestedConditional",
                    "Properties": { "Config": { "Mode": "strict", "Limit": 1 } }
                },
                "Inactive": {
                    "Type": "AWS::Test::NestedConditional",
                    "Properties": { "Config": { "Mode": "relaxed" } }
                },
                "ConditionalMissing": {
                    "Type": "AWS::Test::NestedConditional",
                    "Properties": {
                        "Config": { "Mode": { "Fn::If": ["UseStrict", "strict", "relaxed"] } }
                    }
                },
                "Unknown": {
                    "Type": "AWS::Test::NestedConditional",
                    "Properties": { "Config": { "Mode": { "Ref": "Mode" } } }
                }
            }
        });
        let diagnostics =
            diagnostics_for_template(&store_with_bundled_schema("AWS::Test::NestedConditional", schema), template);

        assert!(diagnostics.iter().any(|diagnostic| {
            diagnostic.rule_id == "F3003" && diagnostic.resource_logical_id() == Some("Missing")
        }));
        assert!(diagnostics.iter().any(|diagnostic| {
            diagnostic.rule_id == "F3034"
                && diagnostic.resource_logical_id() == Some("TooHigh")
                && diagnostic.property_path.as_deref() == Some("Properties.Config.Limit")
        }));
        let conditional_missing = diagnostics
            .iter()
            .find(|diagnostic| {
                diagnostic.rule_id == "F3003" && diagnostic.resource_logical_id() == Some("ConditionalMissing")
            })
            .unwrap_or_else(|| panic!("missing conditional nested requirement: {diagnostics:?}"));
        assert_eq!(conditional_missing.condition_scenario, Some(HashMap::from([("UseStrict".to_string(), true)])));
        for resource in ["Valid", "Inactive", "Unknown"] {
            assert!(
                diagnostics.iter().all(|diagnostic| {
                    diagnostic.resource_logical_id() != Some(resource)
                        || !matches!(diagnostic.rule_id.as_str(), "F3003" | "F3034")
                }),
                "{resource} must not receive a nested conditional finding: {diagnostics:?}"
            );
        }
    }

    #[test]
    fn bundled_false_conditional_branch_rejects_the_selected_world() {
        let schema = json!({
            "typeName": "AWS::Test::FalseConditional",
            "properties": { "Mode": { "type": "string" } },
            "if": true,
            "then": false
        });
        let template = json!({
            "Resources": {
                "Resource": {
                    "Type": "AWS::Test::FalseConditional",
                    "Properties": { "Mode": "value" }
                }
            }
        });

        let diagnostics =
            diagnostics_for_template(&store_with_bundled_schema("AWS::Test::FalseConditional", schema), template);

        assert!(
            diagnostics.iter().any(|diagnostic| {
                diagnostic.rule_id == "F3017" && diagnostic.message.contains("false conditional branch")
            }),
            "selected false branch must reject the resource: {diagnostics:?}"
        );
    }

    #[test]
    fn boolean_conditions_select_the_correct_branch() {
        let schema = json!({
            "typeName": "AWS::Test::BooleanConditional",
            "properties": {
                "Always": {
                    "type": "object",
                    "properties": { "RequiredValue": { "type": "string" } },
                    "if": true,
                    "then": { "required": ["RequiredValue"] }
                },
                "Never": {
                    "type": "object",
                    "properties": {
                        "ThenValue": { "type": "string" },
                        "ElseValue": { "type": "string" }
                    },
                    "if": false,
                    "then": { "required": ["ThenValue"] },
                    "else": { "required": ["ElseValue"] }
                }
            }
        });
        let template = json!({
            "Resources": {
                "Resource": {
                    "Type": "AWS::Test::BooleanConditional",
                    "Properties": { "Always": {}, "Never": {} }
                }
            }
        });
        let diagnostics =
            diagnostics_for_template(&store_with_bundled_schema("AWS::Test::BooleanConditional", schema), template);

        for required in ["RequiredValue", "ElseValue"] {
            assert!(
                diagnostics
                    .iter()
                    .any(|diagnostic| { diagnostic.rule_id == "F3003" && diagnostic.message.contains(required) }),
                "missing {required}: {diagnostics:?}"
            );
        }
        assert!(diagnostics.iter().all(|diagnostic| !diagnostic.message.contains("ThenValue")), "{diagnostics:?}");
    }

    #[test]
    fn empty_nested_object_evaluates_vacuously_true_condition() {
        let schema = json!({
            "typeName": "AWS::Test::EmptyNestedConditional",
            "properties": {
                "Config": {
                    "type": "object",
                    "properties": {
                        "Mode": { "type": "string" },
                        "RequiredWhenModeIsAbsent": { "type": "string" }
                    },
                    "if": { "not": { "required": ["Mode"] } },
                    "then": { "required": ["RequiredWhenModeIsAbsent"] }
                }
            }
        });
        let template = json!({
            "Resources": {
                "Empty": {
                    "Type": "AWS::Test::EmptyNestedConditional",
                    "Properties": { "Config": {} }
                }
            }
        });

        let diagnostics =
            diagnostics_for_template(&store_with_bundled_schema("AWS::Test::EmptyNestedConditional", schema), template);

        assert!(
            diagnostics.iter().any(|diagnostic| {
                diagnostic.rule_id == "F3003" && diagnostic.resource_logical_id() == Some("Empty")
            }),
            "{diagnostics:?}"
        );
    }

    #[test]
    fn bundled_scalar_conditional_uses_standard_rule_and_coercion_warning() {
        let schema = json!({
            "typeName": "AWS::Test::ScalarConditional",
            "properties": {
                "Name": {
                    "if": { "type": "string" },
                    "then": { "pattern": "^ok$" }
                },
                "Count": {
                    "if": { "type": "string" },
                    "then": { "type": "integer" }
                }
            }
        });
        let template = json!({
            "Conditions": { "UseCoercible": { "Fn::Equals": [{ "Ref": "AWS::Region" }, "us-east-1"] } },
            "Resources": {
                "InvalidPattern": {
                    "Type": "AWS::Test::ScalarConditional",
                    "Properties": { "Name": "bad", "Count": "42" }
                },
                "ConditionalCount": {
                    "Type": "AWS::Test::ScalarConditional",
                    "Properties": { "Name": "ok", "Count": { "Fn::If": ["UseCoercible", "42", "not-an-integer"] } }
                }
            }
        });

        let diagnostics =
            diagnostics_for_template(&store_with_bundled_schema("AWS::Test::ScalarConditional", schema), template);

        assert!(
            diagnostics.iter().any(|diagnostic| {
                diagnostic.rule_id == "F3031"
                    && diagnostic.resource_logical_id() == Some("InvalidPattern")
                    && diagnostic.property_path.as_deref() == Some("Properties.Name")
            }),
            "{diagnostics:?}"
        );
        assert!(
            diagnostics.iter().any(|diagnostic| {
                diagnostic.rule_id == "W9003"
                    && diagnostic.resource_logical_id() == Some("InvalidPattern")
                    && diagnostic.property_path.as_deref() == Some("Properties.Count")
            }),
            "{diagnostics:?}"
        );
        assert!(
            diagnostics.iter().all(|diagnostic| {
                diagnostic.resource_logical_id() != Some("InvalidPattern") || diagnostic.rule_id != "F3012"
            }),
            "{diagnostics:?}"
        );
        for (rule_id, expected_value) in [("W9003", true), ("F3012", false)] {
            let diagnostic = diagnostics
                .iter()
                .find(|diagnostic| {
                    diagnostic.rule_id == rule_id
                        && diagnostic.resource_logical_id() == Some("ConditionalCount")
                        && diagnostic.property_path.as_deref() == Some("Properties.Count")
                })
                .unwrap_or_else(|| panic!("missing {rule_id} conditional type finding: {diagnostics:?}"));
            assert_eq!(
                diagnostic.condition_scenario,
                Some(HashMap::from([("UseCoercible".to_string(), expected_value)]))
            );
        }
    }

    #[test]
    fn conditional_union_type_coerces_against_every_allowed_type() {
        let schema = json!({
            "typeName": "AWS::Test::ConditionalUnionType",
            "properties": {
                "Mode": { "type": "string" },
                "Value": {}
            },
            "allOf": [{
                "if": { "required": ["Mode"] },
                "then": { "properties": { "Value": { "type": ["integer", "boolean"] } } }
            }]
        });
        let template = json!({
            "Resources": {
                "Union": {
                    "Type": "AWS::Test::ConditionalUnionType",
                    "Properties": { "Mode": "strict", "Value": "true" }
                }
            }
        });
        let diagnostics =
            diagnostics_for_template(&store_with_bundled_schema("AWS::Test::ConditionalUnionType", schema), template);

        assert!(
            diagnostics.iter().any(|diagnostic| {
                diagnostic.rule_id == "W9003"
                    && diagnostic.resource_logical_id() == Some("Union")
                    && diagnostic.message.contains("boolean")
            }),
            "{diagnostics:?}"
        );
        assert!(
            diagnostics.iter().all(|diagnostic| {
                diagnostic.resource_logical_id() != Some("Union") || diagnostic.rule_id != "F3012"
            }),
            "{diagnostics:?}"
        );
    }

    #[test]
    fn nested_conditional_type_reports_coercion_and_failure_per_world() {
        let schema = json!({
            "typeName": "AWS::Test::NestedConditionalType",
            "properties": {
                "Config": {
                    "type": "object",
                    "properties": {
                        "Mode": { "type": "string" },
                        "Count": {}
                    },
                    "if": { "required": ["Mode"] },
                    "then": { "properties": { "Count": { "type": "integer" } } }
                }
            }
        });
        let template = json!({
            "Conditions": { "UseCoercible": { "Fn::Equals": [{ "Ref": "AWS::Region" }, "us-east-1"] } },
            "Resources": {
                "Nested": {
                    "Type": "AWS::Test::NestedConditionalType",
                    "Properties": {
                        "Config": {
                            "Mode": "strict",
                            "Count": { "Fn::If": ["UseCoercible", "42", "not-an-integer"] }
                        }
                    }
                }
            }
        });
        let diagnostics =
            diagnostics_for_template(&store_with_bundled_schema("AWS::Test::NestedConditionalType", schema), template);

        for (rule_id, expected_value) in [("W9003", true), ("F3012", false)] {
            let diagnostic = diagnostics
                .iter()
                .find(|diagnostic| {
                    diagnostic.rule_id == rule_id
                        && diagnostic.resource_logical_id() == Some("Nested")
                        && diagnostic.property_path.as_deref() == Some("Properties.Config.Count")
                })
                .unwrap_or_else(|| panic!("missing {rule_id} nested conditional type finding: {diagnostics:?}"));
            assert_eq!(
                diagnostic.condition_scenario,
                Some(HashMap::from([("UseCoercible".to_string(), expected_value)]))
            );
        }
    }

    fn atom_owned_conditional_schema(
        type_name: &str,
        property_name: &str,
        constraint: serde_json::Value,
    ) -> serde_json::Value {
        json!({
            "typeName": type_name,
            "properties": {
                "Mode": { "type": "string" },
                (property_name): {}
            },
            "allOf": [{
                "if": {
                    "properties": { "Mode": { "const": "strict" } },
                    "required": ["Mode"]
                },
                "then": {
                    "required": [property_name],
                    "properties": { (property_name): constraint }
                }
            }]
        })
    }

    #[test]
    fn semantic_override_owns_only_its_exact_constraint_atom() {
        let attribute_schema = json!({
            "type": "array",
            "minItems": 2,
            "items": {
                "type": "object",
                "required": ["Name"],
                "properties": { "Name": { "pattern": "^attr-" } }
            }
        });
        let template = json!({
            "Resources": {
                "Missing": {
                    "Type": "AWS::DynamoDB::Table",
                    "Properties": { "Mode": "strict" }
                },
                "TooFew": {
                    "Type": "AWS::DynamoDB::Table",
                    "Properties": {
                        "Mode": "strict",
                        "AttributeDefinitions": [{ "Name": "attr-one" }]
                    }
                },
                "NestedPattern": {
                    "Type": "AWS::DynamoDB::Table",
                    "Properties": {
                        "Mode": "strict",
                        "AttributeDefinitions": [{ "Name": "attr-one" }, { "Name": "invalid" }]
                    }
                },
                "NestedRequired": {
                    "Type": "AWS::DynamoDB::Table",
                    "Properties": {
                        "Mode": "strict",
                        "AttributeDefinitions": [{ "Name": "attr-one" }, {}]
                    }
                }
            }
        });
        let diagnostics = diagnostics_for_template(
            &store_with_bundled_schema(
                "AWS::DynamoDB::Table",
                atom_owned_conditional_schema("AWS::DynamoDB::Table", "AttributeDefinitions", attribute_schema),
            ),
            template,
        );

        for (resource, rule_id) in
            [("Missing", "F3003"), ("TooFew", "E3032"), ("NestedPattern", "F3031"), ("NestedRequired", "F3003")]
        {
            assert!(
                diagnostics.iter().any(|diagnostic| {
                    diagnostic.rule_id == rule_id && diagnostic.resource_logical_id() == Some(resource)
                }),
                "missing {rule_id} for {resource}: {diagnostics:?}"
            );
        }
        assert!(
            diagnostics.iter().all(|diagnostic| {
                diagnostic.resource_logical_id() != Some("TooFew") || diagnostic.rule_id != "F3032"
            }),
            "the semantic minItems owner must suppress only the generic minItems atom: {diagnostics:?}"
        );
    }

    #[test]
    fn conditional_owners_apply_to_the_registered_resource_property_only() {
        let ty = "AWS::DynamoDB::Table";
        let limits = json!({"allOf": [{"minItems": 2}], "items": {"minItems": 2}});
        let schema = json!({
            "properties": {
                "KeySchema": {}, "Config": {"properties": {"KeySchema": {
                    "type": "array", "if": {"type": "array"}, "then": {"minItems": 2}
                }}}
            },
            "if": {"required": ["KeySchema"]},
            "then": {"properties": {"KeySchema": limits}}
        });
        let template = json!({"Resources": {"Table": {"Type": ty, "Properties": {
            "KeySchema": [["primary"]], "Config": {"KeySchema": ["primary"]}
        }}}});
        let diagnostics = diagnostics_for_template(&store_with_bundled_schema(ty, schema), template);
        let mut findings: Vec<_> = diagnostics
            .iter()
            .map(|d| {
                assert!(d.location.is_some());
                (d.property_path.as_deref().unwrap(), d.rule_id.as_str(), d.severity.as_str())
            })
            .collect();
        findings.sort_unstable();
        assert_eq!(
            findings,
            [
                ("Properties.Config.KeySchema", "F3032", "FATAL"),
                ("Properties.KeySchema", "E3032", "ERROR"),
                ("Properties.KeySchema.0", "F3032", "FATAL"),
            ]
        );
    }

    #[test]
    fn mixed_conditional_enum_exclusions_keep_an_owner_per_forbidden_value() {
        let ty = "AWS::RDS::DBCluster";
        let excluded = json!({"not": {"enum": ["admin", "other-reserved"]}});
        let resource = |name| json!({"Type": ty, "Properties": {"Mode": "strict", "MasterUsername": name}});
        let template = json!({"Resources": {
            "Owned": resource("admin"), "Generic": resource("other-reserved"), "Allowed": resource("sample")
        }});
        for schema in [
            atom_owned_conditional_schema(ty, "MasterUsername", excluded.clone()),
            json!({"properties": {"Mode": {}, "MasterUsername": {
                "type": "string", "if": {"type": "string"}, "then": excluded
            }}}),
        ] {
            let diagnostics = diagnostics_for_template(&store_with_bundled_schema(ty, schema), template.clone());
            let mut findings: Vec<_> = diagnostics
                .iter()
                .map(|d| {
                    assert_eq!(d.property_path.as_deref(), Some("Properties.MasterUsername"));
                    assert!(d.location.is_some());
                    (d.resource_logical_id().unwrap(), d.rule_id.as_str(), d.severity.as_str())
                })
                .collect();
            findings.sort_unstable();
            assert_eq!(findings, [("Generic", "F3030", "FATAL"), ("Owned", "E3002", "ERROR")]);
        }
    }

    #[test]
    fn conditional_positive_enums_use_warning_unless_the_extension_owns_the_finding() {
        let ty = "AWS::Test::Modes";
        let resource = |first, second| json!({"Type": ty, "Properties": {"Exact": first, "Insensitive": second}});
        let template = json!({"Resources": {
            "Bad": resource("other","other"), "Valid": resource("OK","oK")
        }});
        for (owner, expected_paths, id) in [
            (None, vec!["Properties.Exact", "Properties.Insensitive"], "W3030"),
            (Some(false), vec!["Properties.Exact"], "E3615"),
            (Some(true), vec!["Properties.Exact", "Properties.Insensitive"], "E3615"),
        ] {
            let mut branch = json!({"if": {"required": ["Exact"]}, "then": {"properties": {
                "Exact": {"enum": ["OK"]}, "Insensitive": {"enumCaseInsensitive": ["OK"]}
            }}});
            if let Some(all_matches) = owner {
                branch[DIAGNOSTIC_RULE] = json!({"ruleId": "E3615", "allMatches": all_matches});
            }
            let schema =
                json!({"properties": {"Exact": {"enum": ["OK", "other"]}, "Insensitive": {}}, "allOf": [branch]});
            let diagnostics = diagnostics_for_template(&store_with_bundled_schema(ty, schema), template.clone());
            let mut paths: Vec<_> = diagnostics
                .iter()
                .map(|d| {
                    assert_eq!(d.resource_logical_id(), Some("Bad"));
                    assert_eq!(d.rule_id, id);
                    let allowed = &d.context.as_ref().unwrap().extra.as_ref().unwrap()["allowed_values"];
                    assert_eq!(allowed.0, json!(["OK"]));
                    assert_eq!(d.severity.as_str(), if owner.is_some() { "ERROR" } else { "WARN" });
                    assert!(d.location.is_some());
                    d.property_path.as_deref().unwrap()
                })
                .collect();
            paths.sort_unstable();
            assert_eq!(paths, expected_paths);
        }
    }

    #[test]
    fn listener_action_order_exclusion_preserves_other_nested_requirements() {
        let schema = json!({
            "typeName": "AWS::ElasticLoadBalancingV2::Listener",
            "properties": {
                "Mode": { "type": "string" },
                "DefaultActions": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "Order": { "type": "integer" },
                            "FixedResponseConfig": { "type": "object" }
                        }
                    }
                }
            },
            "allOf": [{
                "if": { "required": ["Mode"] },
                "then": {
                    "properties": {
                        "DefaultActions": {
                            "items": { "required": ["Order", "FixedResponseConfig"] }
                        }
                    }
                }
            }]
        });
        let template = json!({
            "Resources": {
                "Listener": {
                    "Type": "AWS::ElasticLoadBalancingV2::Listener",
                    "Properties": { "Mode": "strict", "DefaultActions": [{}] }
                }
            }
        });

        let diagnostics = diagnostics_for_template(
            &store_with_bundled_schema("AWS::ElasticLoadBalancingV2::Listener", schema),
            template,
        );

        assert!(
            diagnostics.iter().any(|diagnostic| {
                diagnostic.rule_id == "F3003"
                    && diagnostic.resource_logical_id() == Some("Listener")
                    && diagnostic.message.contains("FixedResponseConfig")
            }),
            "{diagnostics:?}"
        );
        assert!(
            diagnostics.iter().all(|diagnostic| {
                diagnostic.resource_logical_id() != Some("Listener") || !diagnostic.message.contains("Order")
            }),
            "{diagnostics:?}"
        );
    }

    #[test]
    fn overlay_branch_requirements_do_not_inherit_bundled_rule_suppressions() {
        let model = Arc::new(
            SemanticModel::from_bytes(b"Resources:\n  Bucket:\n    Type: AWS::S3::Bucket\n    Properties: {}\n")
                .unwrap(),
        );
        let branch = PropSchema { required: vec!["OwnershipControls".to_string()], ..Default::default() };
        let mut diagnostics = Vec::new();

        validate_sub(
            &mut diagnostics,
            &model,
            "Bucket",
            "AWS::S3::Bucket",
            &[],
            &branch,
            &HashMap::new(),
            "Properties",
            0,
        );

        assert!(
            diagnostics.iter().any(|diagnostic| {
                diagnostic.rule_id == "F3003" && diagnostic.message.contains("OwnershipControls")
            }),
            "{diagnostics:?}"
        );
    }

    #[test]
    fn unresolved_root_selector_selects_neither_conditional_branch() {
        let schema = json!({
            "typeName": "AWS::Test::TriState",
            "properties": {
                "Mode": { "type": "string" },
                "ThenRequired": { "type": "string" },
                "ElseRequired": { "type": "string" }
            },
            "allOf": [{
                "if": { "properties": { "Mode": { "const": "strict" } } },
                "then": { "required": ["ThenRequired"] },
                "else": { "required": ["ElseRequired"] }
            }]
        });
        let template = json!({
            "Parameters": { "Mode": { "Type": "String" } },
            "Resources": {
                "Unknown": {
                    "Type": "AWS::Test::TriState",
                    "Properties": { "Mode": { "Ref": "Mode" } }
                }
            }
        });
        let diagnostics = diagnostics_for_template(&store_with_bundled_schema("AWS::Test::TriState", schema), template);

        assert!(diagnostics.iter().all(|diagnostic| diagnostic.rule_id != "F3003"), "{diagnostics:?}");
    }

    #[test]
    fn absent_optional_condition_property_satisfies_its_schema_vacuously() {
        let schema = json!({
            "typeName": "AWS::Test::OptionalPredicate",
            "properties": {
                "OptionalSelector": { "type": "string" },
                "ThenRequired": { "type": "string" },
                "ElseRequired": { "type": "string" }
            },
            "allOf": [{
                "if": { "properties": { "OptionalSelector": { "const": "strict" } } },
                "then": { "required": ["ThenRequired"] },
                "else": { "required": ["ElseRequired"] }
            }]
        });
        let template = json!({
            "Resources": {
                "MissingSelector": { "Type": "AWS::Test::OptionalPredicate", "Properties": {} }
            }
        });
        let diagnostics =
            diagnostics_for_template(&store_with_bundled_schema("AWS::Test::OptionalPredicate", schema), template);

        assert!(
            diagnostics
                .iter()
                .any(|diagnostic| { diagnostic.rule_id == "F3003" && diagnostic.message.contains("ThenRequired") }),
            "{diagnostics:?}"
        );
        assert!(diagnostics.iter().all(|diagnostic| !diagnostic.message.contains("ElseRequired")), "{diagnostics:?}");
    }

    #[test]
    fn conditional_type_atom_reports_the_standard_type_rule() {
        let schema = atom_owned_conditional_schema("AWS::Test::ConditionalType", "Count", json!({ "type": "integer" }));
        let template = json!({
            "Resources": {
                "WrongType": {
                    "Type": "AWS::Test::ConditionalType",
                    "Properties": { "Mode": "strict", "Count": "not-an-integer" }
                }
            }
        });
        let diagnostics =
            diagnostics_for_template(&store_with_bundled_schema("AWS::Test::ConditionalType", schema), template);

        assert!(
            diagnostics.iter().any(|diagnostic| {
                diagnostic.rule_id == "F3012"
                    && diagnostic.resource_logical_id() == Some("WrongType")
                    && diagnostic.property_path.as_deref() == Some("Properties.Count")
            }),
            "{diagnostics:?}"
        );
    }

    #[test]
    fn dotted_property_names_keep_structural_and_scalar_findings() {
        let schema = atom_owned_conditional_schema(
            "AWS::Test::DottedKeys",
            "Config",
            json!({
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "known.key": { "type": "string", "pattern": "^ok$" }
                }
            }),
        );
        let template = json!({
            "Resources": {
                "Dotted": {
                    "Type": "AWS::Test::DottedKeys",
                    "Properties": {
                        "Mode": "strict",
                        "Config": { "known.key": "bad", "unexpected.key": true }
                    }
                }
            }
        });
        let diagnostics =
            diagnostics_for_template(&store_with_bundled_schema("AWS::Test::DottedKeys", schema), template);

        for (rule_id, property_path) in
            [("F3002", "Properties.Config.unexpected.key"), ("F3031", "Properties.Config.known.key")]
        {
            assert!(
                diagnostics.iter().any(|diagnostic| {
                    diagnostic.rule_id == rule_id
                        && diagnostic.property_path.as_deref() == Some(property_path)
                        && diagnostic.location.is_some()
                }),
                "missing {rule_id} at {property_path}: {diagnostics:?}"
            );
        }
    }

    #[test]
    fn semantic_conditional_ownership_requires_the_exact_constraint_value() {
        let current_retention = PropSchema { maximum: Some(35.0), ..Default::default() };
        let future_retention = PropSchema { maximum: Some(90.0), ..Default::default() };
        assert!(
            conditional_constraint_rule(
                "AWS::RDS::DBInstance",
                "BackupRetentionPeriod",
                StandardConditionalConstraint::Maximum,
                &current_retention,
            )
            .is_some()
        );
        assert!(
            conditional_constraint_rule(
                "AWS::RDS::DBInstance",
                "BackupRetentionPeriod",
                StandardConditionalConstraint::Maximum,
                &future_retention,
            )
            .is_none()
        );

        let mixed_exclusions =
            PropSchema { not_enum: vec![json!("admin"), json!("future-reserved-name")], ..Default::default() };
        let definitions = HashMap::new();
        let model = SemanticModel::from_bytes(b"Resources: {}").unwrap();
        let excluded_values = [DedicatedConstraintValue::NotEnum("admin")];
        let generic = project_conditional_constraint(
            &mixed_exclusions,
            &definitions,
            StandardConditionalConstraint::NotEnum,
            true,
            ConditionalConstraintProjection::Excluding(&excluded_values),
            0,
            &model,
        )
        .expect("the unowned exclusion must remain");
        assert_eq!(generic.not_enum, [json!("future-reserved-name")]);

        let owned = project_conditional_constraint(
            &mixed_exclusions,
            &definitions,
            StandardConditionalConstraint::NotEnum,
            true,
            ConditionalConstraintProjection::Only(DedicatedConstraintValue::NotEnum("admin")),
            0,
            &model,
        )
        .expect("the owned exclusion must be projected");
        assert_eq!(owned.not_enum, [json!("admin")]);
    }

    #[test]
    fn provider_and_extension_requirements_on_the_same_property_keep_their_owners() {
        let resource_type = "AWS::Lambda::EventSourceMapping";
        let schema = json!({
            "properties": {"Mode": {}, "StartingPosition": {}},
            "allOf": [
                {"if": {"properties": {"Mode": {"const": "stream"}}, "required": ["Mode"]},
                 "then": {"required": ["StartingPosition"]},
                 (DIAGNOSTIC_RULE): {"ruleId": "E3633", "allMatches": false}},
                {"if": {"properties": {"Mode": {"const": "new-mode"}}, "required": ["Mode"]},
                 "then": {"required": ["StartingPosition"]}}
            ]
        });
        let template = json!({"Resources": {
            "Stream": {"Type": resource_type, "Properties": {"Mode": "stream"}},
            "NewMode": {"Type": resource_type, "Properties": {"Mode": "new-mode"}},
            "Complete": {"Type": resource_type, "Properties": {"Mode": "new-mode", "StartingPosition": "LATEST"}}
        }});
        let mut missing: Vec<_> = diagnostics_for_template(&store_with_bundled_schema(resource_type, schema), template)
            .into_iter()
            .filter(|finding| {
                finding.message.contains("StartingPosition") && matches!(finding.rule_id.as_str(), "F3003" | "E3633")
            })
            .map(|finding| (finding.resource_logical_id().unwrap().to_owned(), finding.rule_id))
            .collect();
        missing.sort();
        assert_eq!(missing, [("NewMode".into(), "F3003".into()), ("Stream".into(), "E3633".into())]);
    }

    #[test]
    fn fresh_db_cluster_with_master_password_requires_username() {
        let template = json!({"Resources": {
            "Fresh": {"Type": "AWS::RDS::DBCluster", "Properties": {
                "Engine": "aurora-mysql", "MasterUserPassword": {"Ref": "Password"}
            }},
            "Restored": {"Type": "AWS::RDS::DBCluster", "Properties": {
                "Engine": "aurora-mysql", "SnapshotIdentifier": "source-snapshot"
            }}
        }, "Parameters": {"Password": {"Type": "String", "NoEcho": true}}});
        let findings = diagnostics_for_template(&CompiledSchemaStore::new(), template);
        let missing: Vec<_> = findings
            .iter()
            .filter(|finding| finding.rule_id == "F3003" && finding.message.contains("MasterUsername"))
            .map(Diagnostic::resource_logical_id)
            .collect();
        assert_eq!(missing, [Some("Fresh")]);
    }

    #[test]
    fn selected_branch_keeps_negated_conjunction_atomic() {
        let type_name = "AWS::Test::ConditionalExclusion";
        let schema = atom_owned_conditional_schema(
            type_name,
            "Name",
            json!({
                "not": { "type": "string", "const": "reserved" }
            }),
        );
        let resource = |name| json!({ "Type": type_name, "Properties": { "Mode": "strict", "Name": name } });
        let template = json!({ "Resources": { "Allowed": resource("ordinary"), "Excluded": resource("reserved") } });

        let diagnostics = diagnostics_for_template(&store_with_bundled_schema(type_name, schema), template);
        let violations: Vec<_> = diagnostics
            .iter()
            .map(|diagnostic| {
                (diagnostic.resource_logical_id(), diagnostic.rule_id.as_str(), diagnostic.property_path.as_deref())
            })
            .collect();
        assert_eq!(violations, [(Some("Excluded"), "F3002", Some("Properties.Name"))]);
    }

    #[test]
    fn referenced_conditional_branch_enforces_the_selected_definition() {
        let type_name = "AWS::Test::ConditionalReference";
        let schema = json!({
            "typeName": type_name,
            "properties": { "Mode": {}, "Name": {}, "Count": {} },
            "definitions": { "Strict": { "required": ["Name"], "properties": { "Count": { "minimum": 1 } } } },
            "if": { "properties": { "Mode": { "const": "strict" } }, "required": ["Mode"] },
            "then": { "$ref": "#/definitions/Strict" }
        });
        let resource = |mode, count| json!({ "Type": type_name, "Properties": { "Mode": mode, "Count": count } });
        let template = json!({ "Resources": {
            "Strict": resource("strict", 0), "Relaxed": resource("relaxed", 0),
            "Valid": { "Type": type_name, "Properties": { "Mode": "strict", "Name": "sample", "Count": 1 } }
        } });

        let diagnostics = diagnostics_for_template(&store_with_bundled_schema(type_name, schema), template);
        let violations: BTreeSet<_> = diagnostics
            .iter()
            .map(|diagnostic| {
                (diagnostic.resource_logical_id(), diagnostic.rule_id.as_str(), diagnostic.property_path.as_deref())
            })
            .collect();
        assert_eq!(
            violations,
            BTreeSet::from([
                (Some("Strict"), "F3003", Some("Properties")),
                (Some("Strict"), "F3034", Some("Properties.Count"))
            ])
        );
    }

    #[test]
    fn direct_conditional_cardinality_preserves_the_dynamodb_owner() {
        let type_name = "AWS::DynamoDB::Table";
        let schema = json!({
            "typeName": type_name,
            "properties": { "KeySchema": { "type": "array", "if": { "type": "array" }, "then": { "minItems": 2 } } }
        });
        let resource = |keys| json!({ "Type": type_name, "Properties": { "KeySchema": keys } });
        let template = json!({ "Resources": {
            "TooFew": resource(json!(["Partition"])), "Valid": resource(json!(["Partition", "Sort"]))
        } });

        let diagnostics = diagnostics_for_template(&store_with_bundled_schema(type_name, schema), template);
        let violations: Vec<_> = diagnostics
            .iter()
            .map(|diagnostic| {
                (
                    diagnostic.resource_logical_id(),
                    diagnostic.rule_id.as_str(),
                    diagnostic.severity,
                    diagnostic.property_path.as_deref(),
                )
            })
            .collect();
        assert_eq!(violations, [(Some("TooFew"), "E3032", rules::Severity::Error, Some("Properties.KeySchema"))]);
        assert!(diagnostics[0].message.ends_with("for a table with local secondary indexes"));
    }

    #[test]
    fn conditional_atom_collection_classifies_every_projectable_constraint() {
        let schema = PropSchema {
            boolean_schema: Some(false),
            prop_type: Some(PropType::Single("object".to_string())),
            enum_values: vec![json!("exact")],
            enum_case_insensitive: vec![json!("insensitive")],
            not_enum: vec![json!("excluded")],
            not_schema: Some(Box::new(PropSchema { maximum: Some(5.0), ..Default::default() })),
            contains: Some(Box::new(PropSchema { const_value: Some(json!("item")), ..Default::default() })),
            member_constraints: crate::compiled::MemberKeyFields {
                property_names: Some(Box::new(PropSchema { pattern: Some("^name".to_string()), ..Default::default() })),
                unique_keys: Some(Box::new(["Name".into()])),
            }
            .into(),
            const_value: Some(json!("fixed")),
            pattern: Some("^value$".to_string()),
            format: Some("AWS::Logs::LogGroup.Name".to_string()),
            minimum: Some(1.0),
            maximum: Some(2.0),
            exclusive_minimum: Some(0.0),
            exclusive_maximum: Some(3.0),
            multiple_of: Some(0.5),
            min_length: Some(1),
            max_length: Some(2),
            min_items: Some(1),
            max_items: Some(2),
            min_properties: Some(1),
            max_properties: Some(2),
            unique_items: Some(true),
            required: vec!["Required".to_string()],
            additional_properties: Some(false),
            all_of: vec![PropSchema::default()],
            any_of: vec![PropSchema::default()],
            one_of: vec![PropSchema::default()],
            dependent_required: HashMap::from([("A".to_string(), vec!["B".to_string()])]),
            dependent_excluded: HashMap::from([("C".to_string(), vec!["D".to_string()])]),
            schema_dependencies: HashMap::from([(
                "Mode".to_string(),
                PropSchema { required: vec!["Detail".to_string()], ..Default::default() },
            )])
            .into(),
            required_or: vec!["E".to_string()],
            required_xor: vec!["F".to_string()],
            ..Default::default()
        };
        let mut atoms = BTreeSet::new();
        collect_direct_conditional_constraint_atoms(&schema, &mut atoms);

        assert_eq!(atoms, StandardConditionalConstraint::ALL.into_iter().collect());
    }

    #[test]
    fn bundled_conditional_constraints_report_only_violating_fn_if_worlds() {
        let template = json!({
            "Conditions": {
                "UseStrictMode": { "Fn::Equals": [{ "Ref": "AWS::Region" }, "us-east-1"] },
                "IncludeEntry": { "Fn::Equals": [{ "Ref": "AWS::Region" }, "us-west-2"] },
                "UseAllowedCode": { "Fn::Equals": [{ "Ref": "AWS::Region" }, "eu-west-1"] }
            },
            "Resources": {
                "ConditionalRequired": conditional_constraint_resource(json!({
                    "Mode": { "Fn::If": ["UseStrictMode", "strict", "relaxed"] },
                    "Forbidden": "allowed",
                    "Entries": [{ "Code": "ok-one" }]
                })),
                "ConditionalCollection": conditional_constraint_resource(json!({
                    "Mode": "strict", "RequiredName": "name", "Forbidden": "allowed",
                    "Entries": { "Fn::If": ["IncludeEntry", [{ "Code": "ok-one" }], []] }
                })),
                "ConditionalItem": conditional_constraint_resource(json!({
                    "Mode": "strict", "RequiredName": "name", "Forbidden": "allowed",
                    "Entries": [{ "Code": { "Fn::If": ["UseAllowedCode", "ok-one", "ok-three"] } }]
                }))
            }
        });
        let diagnostics = diagnostics_for_template(
            &store_with_bundled_schema("AWS::Test::ConditionalConstraints", generic_conditional_constraint_schema()),
            template,
        );

        for (resource, rule_id, condition, value) in [
            ("ConditionalRequired", "F3003", "UseStrictMode", true),
            ("ConditionalCollection", "F3032", "IncludeEntry", false),
            ("ConditionalItem", "W3030", "UseAllowedCode", false),
        ] {
            let finding = diagnostics
                .iter()
                .find(|diagnostic| diagnostic.rule_id == rule_id && diagnostic.resource_logical_id() == Some(resource))
                .unwrap_or_else(|| panic!("missing {rule_id} for {resource}: {diagnostics:?}"));
            assert_eq!(
                finding.condition_scenario,
                Some(HashMap::from([(condition.to_string(), value)])),
                "{resource} must identify only its violating world"
            );
        }
        assert!(diagnostics.iter().all(|diagnostic| {
            diagnostic.resource_logical_id() != Some("ConditionalItem") || diagnostic.rule_id != "F3030"
        }));
    }

    #[test]
    fn conditional_cardinality_uses_only_the_selected_schema_world() {
        let template = json!({
            "Conditions": { "UseStrict": { "Fn::Equals": [{ "Ref": "AWS::Region" }, "us-east-1"] } },
            "Resources": {
                "UnreachableViolation": conditional_constraint_resource(json!({
                    "Mode": { "Fn::If": ["UseStrict", "strict", "relaxed"] },
                    "RequiredName": "name",
                    "Forbidden": "allowed",
                    "Entries": { "Fn::If": ["UseStrict", [{ "Code": "ok-one" }], [
                        { "Code": "ok-one" }, { "Code": "ok-two" }, { "Code": "ok-one" }
                    ]] }
                })),
                "ReachableViolation": conditional_constraint_resource(json!({
                    "Mode": { "Fn::If": ["UseStrict", "strict", "relaxed"] },
                    "RequiredName": "name",
                    "Forbidden": "allowed",
                    "Entries": { "Fn::If": ["UseStrict", [
                        { "Code": "ok-one" }, { "Code": "ok-two" }, { "Code": "ok-one" }
                    ], [{ "Code": "ok-one" }]] }
                }))
            }
        });
        let diagnostics = diagnostics_for_template(
            &store_with_bundled_schema("AWS::Test::ConditionalConstraints", generic_conditional_constraint_schema()),
            template,
        );

        assert!(diagnostics.iter().all(|diagnostic| {
            diagnostic.resource_logical_id() != Some("UnreachableViolation") || diagnostic.rule_id != "F3032"
        }));
        let finding = diagnostics
            .iter()
            .find(|diagnostic| {
                diagnostic.resource_logical_id() == Some("ReachableViolation") && diagnostic.rule_id == "F3032"
            })
            .unwrap_or_else(|| panic!("missing reachable cardinality finding: {diagnostics:?}"));
        assert_eq!(finding.condition_scenario, Some(HashMap::from([("UseStrict".to_string(), true)])));
    }

    #[test]
    fn a_condition_stating_nothing_never_selects_its_branch() {
        let mut properties = HashMap::new();
        properties.insert("Subnets".to_string(), PropSchema::default());
        properties.insert("SecurityGroups".to_string(), PropSchema::default());
        let mut store = CompiledSchemaStore::new();
        store.insert_schema(CompiledSchema {
            type_name: "AWS::Test::Stale".to_string(),
            properties,
            if_then_else: vec![IfThenElse {
                condition: ConditionSchema::default(),
                then_schema: Some(SubSchema {
                    dependent_required: HashMap::from([("Subnets".to_string(), vec!["SecurityGroups".to_string()])]),
                    ..Default::default()
                }),
                else_schema: None,
                diagnostic_rule: None,
                source: None,
                enforce_full_branch: false,
            }],
            ..Default::default()
        });
        let template = json!({
            "Resources": { "Stale": { "Type": "AWS::Test::Stale", "Properties": { "Subnets": ["subnet-a"] } } }
        });

        let diagnostics = diagnostics_for_template(&store, template);
        assert!(diagnostics.iter().all(|d| d.rule_id != "F3021"), "{diagnostics:?}");
    }

    #[test]
    fn format_value_wraps_strings_in_quotes() {
        assert_eq!(format_value(&json!("hello")), "'hello'");
    }

    #[test]
    fn format_value_renders_non_strings_directly() {
        assert_eq!(format_value(&json!(42)), "42");
        assert_eq!(format_value(&json!(true)), "true");
        assert_eq!(format_value(&json!(null)), "null");
    }

    #[test]
    fn single_type_compatible_same_type() {
        assert!(single_type_compatible("string", "string"));
        assert!(single_type_compatible("integer", "integer"));
    }

    #[test]
    fn single_type_compatible_integer_number_interchangeable() {
        assert!(single_type_compatible("integer", "number"));
        assert!(single_type_compatible("number", "integer"));
    }

    #[test]
    fn single_type_compatible_string_to_number_coercion() {
        assert!(single_type_compatible("string", "number"));
        assert!(single_type_compatible("string", "integer"));
    }

    #[test]
    fn single_type_compatible_number_to_string_coercion() {
        assert!(single_type_compatible("number", "string"));
        assert!(single_type_compatible("integer", "string"));
        assert!(single_type_compatible("boolean", "string"));
    }

    #[test]
    fn single_type_compatible_null_always_compatible() {
        assert!(single_type_compatible("string", "null"));
        assert!(single_type_compatible("array", "null"));
    }

    #[test]
    fn single_type_compatible_incompatible() {
        assert!(!single_type_compatible("string", "array"));
        assert!(!single_type_compatible("array", "object"));
        assert!(!single_type_compatible("boolean", "integer"));
    }

    #[test]
    fn param_type_number() {
        assert_eq!(cfn_param_type_to_schema_type("Number"), "number");
    }

    #[test]
    fn param_type_string() {
        assert_eq!(cfn_param_type_to_schema_type("String"), "string");
    }

    #[test]
    fn param_type_comma_delimited_list() {
        assert_eq!(cfn_param_type_to_schema_type("CommaDelimitedList"), "array");
    }

    #[test]
    fn param_type_list_prefix() {
        assert_eq!(cfn_param_type_to_schema_type("List<Number>"), "array");
        assert_eq!(cfn_param_type_to_schema_type("List<AWS::EC2::Subnet::Id>"), "array");
    }

    #[test]
    fn param_type_ssm_parameter() {
        assert_eq!(cfn_param_type_to_schema_type("AWS::SSM::Parameter::Value<String>"), "string");
    }

    #[test]
    fn param_type_unknown_defaults_to_string() {
        assert_eq!(cfn_param_type_to_schema_type("AWS::EC2::VPC::Id"), "string");
    }

    #[test]
    fn resolve_json_pointer_root() {
        let data = json!({"a": 1});
        let result = resolve_json_pointer(&data, "/");
        assert_eq!(result, json!({"a": 1}));
    }

    #[test]
    fn resolve_json_pointer_nested() {
        let data = json!({"a": {"b": {"c": 42}}});
        assert_eq!(resolve_json_pointer(&data, "/a/b/c"), json!(42));
    }

    #[test]
    fn resolve_json_pointer_missing_key() {
        let data = json!({"a": 1});
        assert_eq!(resolve_json_pointer(&data, "/b"), json!(null));
    }

    #[test]
    fn resolve_json_pointer_array_index() {
        let data = json!({"items": [10, 20, 30]});
        assert_eq!(resolve_json_pointer(&data, "/items/1"), json!(20));
    }

    #[test]
    fn resolve_json_pointer_array_out_of_bounds() {
        let data = json!({"items": [10]});
        assert_eq!(resolve_json_pointer(&data, "/items/5"), json!(null));
    }

    #[test]
    fn resolve_json_pointer_non_numeric_index_on_array() {
        let data = json!([1, 2, 3]);
        assert_eq!(resolve_json_pointer(&data, "/abc"), json!(null));
    }

    #[test]
    fn resolve_json_pointer_scalar_intermediate() {
        let data = json!({"a": "string_value"});
        assert_eq!(resolve_json_pointer(&data, "/a/b"), json!(null));
    }

    #[test]
    fn resolve_data_simple_reference() {
        let schema = json!({"$data": "/source/protocol"});
        let context = json!({"source": {"protocol": "tcp"}});
        assert_eq!(resolve_data_in_schema(&schema, &context), json!("tcp"));
    }

    #[test]
    fn resolve_data_missing_reference() {
        let schema = json!({"$data": "/missing/path"});
        let context = json!({"source": {"protocol": "tcp"}});
        assert_eq!(resolve_data_in_schema(&schema, &context), json!(null));
    }

    #[test]
    fn resolve_data_nested_object() {
        let schema = json!({
            "properties": {
                "port": {"const": {"$data": "/source/port"}}
            }
        });
        let context = json!({"source": {"port": 443}});
        let resolved = resolve_data_in_schema(&schema, &context);
        assert_eq!(resolved["properties"]["port"]["const"], json!(443));
    }

    #[test]
    fn resolve_data_array() {
        let schema = json!([{"$data": "/a"}, {"$data": "/b"}]);
        let context = json!({"a": 1, "b": 2});
        assert_eq!(resolve_data_in_schema(&schema, &context), json!([1, 2]));
    }

    #[test]
    fn resolve_data_non_object_passthrough() {
        assert_eq!(resolve_data_in_schema(&json!("plain"), &json!({})), json!("plain"));
        assert_eq!(resolve_data_in_schema(&json!(42), &json!({})), json!(42));
        assert_eq!(resolve_data_in_schema(&json!(null), &json!({})), json!(null));
    }

    #[test]
    fn resolve_data_lookup() {
        let schema = json!({
            "$lookup": {
                "key": {"$data": "/source/engine"},
                "map": {
                    "aurora": {"const": 3306},
                    "redis": {"const": 6379}
                }
            }
        });
        let context = json!({"source": {"engine": "aurora"}});
        assert_eq!(resolve_data_in_schema(&schema, &context), json!({"const": 3306}));
    }

    #[test]
    fn resolve_data_lookup_missing_key() {
        let schema = json!({
            "$lookup": {
                "key": {"$data": "/source/engine"},
                "map": {"aurora": 3306}
            }
        });
        let context = json!({"source": {"engine": "postgres"}});
        assert_eq!(resolve_data_in_schema(&schema, &context), json!(null));
    }

    #[test]
    fn types_compatible_single() {
        assert!(types_compatible("string", &PropType::Single("string".into())));
        assert!(!types_compatible("array", &PropType::Single("string".into())));
    }

    #[test]
    fn types_compatible_multi() {
        let pt = PropType::Multi(vec!["string".into(), "null".into()]);
        assert!(types_compatible("string", &pt));
        assert!(types_compatible("integer", &pt));
        assert!(!types_compatible("array", &PropType::Multi(vec!["string".into(), "integer".into()])));
    }

    #[test]
    fn single_type_double_and_float_are_number() {
        assert!(single_type(&json!(3.14), "double"));
        assert!(single_type(&json!(3.14), "float"));
        assert!(single_type(&json!(42), "double"));
    }

    #[test]
    fn single_type_integer_rejects_fractional() {
        assert!(!single_type(&json!(3.14), "integer"));
    }

    #[test]
    fn single_type_integer_accepts_whole_float() {
        assert!(single_type(&json!(5.0), "integer"));
    }

    #[test]
    fn find_prop_schema_direct_lookup() {
        let mut props = HashMap::new();
        props.insert(
            "Name".into(),
            PropSchema { prop_type: Some(PropType::Single("string".into())), ..Default::default() },
        );
        let defs = HashMap::new();
        let result = find_prop_schema("Name", &props, &defs).expect("Name should be found");
        assert_eq!(result.prop_type.as_ref().unwrap().primary(), Some("string"));
    }

    #[test]
    fn find_prop_schema_nested_path() {
        let inner = PropSchema { prop_type: Some(PropType::Single("integer".into())), ..Default::default() };
        let mut inner_props = HashMap::new();
        inner_props.insert("Port".into(), inner);
        let outer = PropSchema { properties: inner_props, ..Default::default() };
        let mut props = HashMap::new();
        props.insert("Config".into(), outer);
        let defs = HashMap::new();
        let result = find_prop_schema("Config.Port", &props, &defs).expect("Config.Port should be found");
        assert_eq!(result.prop_type.as_ref().unwrap().primary(), Some("integer"));
    }

    #[test]
    fn find_prop_schema_missing_returns_none() {
        let props = HashMap::new();
        let defs = HashMap::new();
        assert!(find_prop_schema("Missing", &props, &defs).is_none(), "missing prop should return None");
    }

    #[test]
    fn find_prop_schema_resolves_ref() {
        let mut props = HashMap::new();
        props.insert("Config".into(), PropSchema { ref_name: Some("ConfigDef".into()), ..Default::default() });
        let mut defs = HashMap::new();
        defs.insert(
            "ConfigDef".into(),
            PropSchema { prop_type: Some(PropType::Single("object".into())), ..Default::default() },
        );
        let result = find_prop_schema("Config", &props, &defs).expect("Config should be found");
        assert_eq!(result.prop_type.as_ref().unwrap().primary(), Some("object"));
    }

    #[test]
    fn find_prop_schema_deep_direct() {
        let mut props = HashMap::new();
        props.insert(
            "Name".into(),
            PropSchema { prop_type: Some(PropType::Single("string".into())), ..Default::default() },
        );
        let schema = CompiledSchema { type_name: "Test".into(), properties: props, ..Default::default() };
        assert!(find_prop_schema_deep("Name", &schema).is_some(), "direct property should be found");
    }

    #[test]
    fn find_prop_schema_deep_searches_one_of() {
        let mut sub_props = HashMap::new();
        sub_props.insert(
            "Special".into(),
            PropSchema { prop_type: Some(PropType::Single("boolean".into())), ..Default::default() },
        );
        let schema = CompiledSchema {
            type_name: "Test".into(),
            one_of: vec![crate::compiled::SubSchema { properties: sub_props, ..Default::default() }],
            ..Default::default()
        };
        let result = find_prop_schema_deep("Special", &schema);
        assert!(result.is_some(), "expected to find Special in oneOf sub-schema");
        assert_eq!(result.unwrap().prop_type.as_ref().unwrap().primary(), Some("boolean"));
    }

    #[test]
    fn find_prop_schema_deep_searches_if_then_else() {
        let mut then_props = HashMap::new();
        then_props.insert(
            "ConditionalProp".into(),
            PropSchema { prop_type: Some(PropType::Single("string".into())), ..Default::default() },
        );
        let schema = CompiledSchema {
            type_name: "Test".into(),
            if_then_else: vec![crate::compiled::IfThenElse {
                condition: Default::default(),
                then_schema: Some(crate::compiled::SubSchema { properties: then_props, ..Default::default() }),
                else_schema: None,
                diagnostic_rule: None,
                source: None,
                enforce_full_branch: false,
            }],
            ..Default::default()
        };
        assert!(
            find_prop_schema_deep("ConditionalProp", &schema).is_some(),
            "conditional property should be found via if-then-else"
        );
    }

    #[test]
    fn empty_condition_is_proven_true() {
        let cond = ConditionSchema::default();
        let keys = vec!["A".into(), "B".into()];
        let model = Arc::new(SemanticModel::from_bytes(
            b"AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  R:\n    Type: AWS::CloudFormation::WaitConditionHandle"
        ).unwrap());
        let defs = HashMap::new();
        assert_eq!(condition_match_state(&cond, &keys, &model, "R", &defs), ConditionMatchState::ProvenTrue);
    }

    #[test]
    fn opaque_object_selector_is_unknown_instead_of_selecting_else() {
        let condition = ConditionSchema {
            properties: HashMap::from([(
                "Selector".to_string(),
                PropSchema {
                    prop_type: Some(PropType::Single("object".to_string())),
                    required: vec!["Kind".to_string()],
                    ..Default::default()
                },
            )]),
            ..Default::default()
        };
        let object = json!({ "Selector": { "Ref": "Config" } });

        assert_eq!(
            condition_schema_value_match_state(&condition, &object, &HashMap::new(), 0),
            ConditionMatchState::Unknown
        );
    }

    #[test]
    fn missing_required_key_is_proven_false() {
        let cond = ConditionSchema { required: vec!["MissingKey".into()], ..Default::default() };
        let keys = vec!["A".into()];
        let model = Arc::new(SemanticModel::from_bytes(
            b"AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  R:\n    Type: AWS::CloudFormation::WaitConditionHandle"
        ).unwrap());
        let defs = HashMap::new();
        assert_eq!(condition_match_state(&cond, &keys, &model, "R", &defs), ConditionMatchState::ProvenFalse);
    }

    #[test]
    fn schema_value_matches_required_groups_with_null_members_absent() {
        let defs = HashMap::new();
        let required_or = PropSchema { required_or: vec!["A".into(), "B".into()], ..Default::default() };
        assert!(schema_value_matches(&json!({ "A": 1 }), &required_or, &defs, 0));
        assert!(!schema_value_matches(&json!({ "A": null }), &required_or, &defs, 0));

        let required_xor = PropSchema { required_xor: vec!["A".into(), "B".into()], ..Default::default() };
        assert!(schema_value_matches(&json!({ "A": 1, "B": null }), &required_xor, &defs, 0));
        assert!(!schema_value_matches(&json!({ "A": 1, "B": 2 }), &required_xor, &defs, 0));
        assert!(!schema_value_matches(&json!({ "A": null, "B": null }), &required_xor, &defs, 0));
    }

    #[test]
    fn gather_reference_targets_preserve_wildcard_branch_conditions() {
        let template = json!({
            "Parameters": { "UseFirst": { "Type": "String" } },
            "Conditions": { "UseFirst": { "Fn::Equals": [{ "Ref": "UseFirst" }, "yes"] } },
            "Resources": {
                "Template": {
                    "Type": "AWS::EC2::LaunchTemplate",
                    "Properties": {
                        "LaunchTemplateData": {
                            "SecurityGroupIds": [{ "Fn::If": ["UseFirst", { "Ref": "FirstGroup" }, { "Ref": "SecondGroup" }] }]
                        }
                    }
                },
                "FirstGroup": { "Type": "AWS::EC2::SecurityGroup", "Properties": { "GroupDescription": "first" } },
                "SecondGroup": { "Type": "AWS::EC2::SecurityGroup", "Properties": { "GroupDescription": "second" } }
            }
        });
        let model = Arc::new(SemanticModel::from_bytes(template.to_string().as_bytes()).unwrap());

        let targets = gather_reference_targets(
            &CompiledSchemaStore::new(),
            &model,
            outer_resolved_scenarios(&model, "Template", "Properties.LaunchTemplateData.SecurityGroupIds.{}"),
            false,
        );

        assert_eq!(
            targets,
            vec![
                ("FirstGroup".to_string(), HashMap::from([("UseFirst".to_string(), true)])),
                ("SecondGroup".to_string(), HashMap::from([("UseFirst".to_string(), false)])),
            ]
        );
    }

    #[test]
    fn gather_rule_defers_unresolved_parameter_values() {
        let template = json!({
            "Parameters": {
                "ClusterEncrypted": { "Type": "String" },
                "SharedEncrypted": { "Type": "String", "AllowedValues": ["true", "false"] }
            },
            "Resources": {
                "UnknownCluster": {
                    "Type": "AWS::RDS::DBCluster",
                    "Properties": { "Engine": "aurora", "StorageEncrypted": { "Ref": "ClusterEncrypted" } }
                },
                "UnknownInstance": {
                    "Type": "AWS::RDS::DBInstance",
                    "Properties": {
                        "Engine": "aurora",
                        "DBInstanceClass": "db.r6g.large",
                        "DBClusterIdentifier": { "Ref": "UnknownCluster" },
                        "StorageEncrypted": true
                    }
                },
                "SharedCluster": {
                    "Type": "AWS::RDS::DBCluster",
                    "Properties": { "Engine": "aurora", "StorageEncrypted": { "Ref": "SharedEncrypted" } }
                },
                "SharedInstance": {
                    "Type": "AWS::RDS::DBInstance",
                    "Properties": {
                        "Engine": "aurora",
                        "DBInstanceClass": "db.r6g.large",
                        "DBClusterIdentifier": { "Ref": "SharedCluster" },
                        "StorageEncrypted": { "Ref": "SharedEncrypted" }
                    }
                }
            }
        });
        let model = Arc::new(SemanticModel::from_bytes(template.to_string().as_bytes()).unwrap());
        let diagnostics = validate_all_resources(&CompiledSchemaStore::new(), &model, None);
        let false_positives: Vec<&Diagnostic> = diagnostics
            .iter()
            .filter(|diagnostic| {
                diagnostic.rule_id == "E3709"
                    && matches!(diagnostic.resource_logical_id(), Some("UnknownInstance" | "SharedInstance"))
            })
            .collect();

        assert!(
            false_positives.is_empty(),
            "parameter-derived encryption state is unknown until deployment: {false_positives:?}"
        );
    }

    #[test]
    fn gather_rule_merges_only_compatible_reference_and_property_worlds() {
        let template = json!({
            "Parameters": { "UseEncrypted": { "Type": "String" } },
            "Conditions": { "UseEncrypted": { "Fn::Equals": [{ "Ref": "UseEncrypted" }, "yes"] } },
            "Resources": {
                "EncryptedCluster": {
                    "Type": "AWS::RDS::DBCluster",
                    "Properties": { "Engine": "aurora", "StorageEncrypted": true }
                },
                "PlainCluster": {
                    "Type": "AWS::RDS::DBCluster",
                    "Properties": {
                        "Engine": "aurora",
                        "StorageEncrypted": { "Fn::If": ["UseEncrypted", true, { "Ref": "AWS::NoValue" }] }
                    }
                },
                "MatchingInstance": {
                    "Type": "AWS::RDS::DBInstance",
                    "Properties": {
                        "Engine": "aurora",
                        "DBInstanceClass": "db.r6g.large",
                        "DBClusterIdentifier": {
                            "Fn::If": ["UseEncrypted", { "Ref": "EncryptedCluster" }, { "Ref": "PlainCluster" }]
                        },
                        "StorageEncrypted": { "Fn::If": ["UseEncrypted", true, false] }
                    }
                },
                "MismatchingInstance": {
                    "Type": "AWS::RDS::DBInstance",
                    "Properties": {
                        "Engine": "aurora",
                        "DBInstanceClass": "db.r6g.large",
                        "DBClusterIdentifier": {
                            "Fn::If": ["UseEncrypted", { "Ref": "EncryptedCluster" }, { "Ref": "PlainCluster" }]
                        },
                        "StorageEncrypted": true
                    }
                }
            }
        });
        let model = Arc::new(SemanticModel::from_bytes(template.to_string().as_bytes()).unwrap());
        let diagnostics = validate_all_resources(&CompiledSchemaStore::new(), &model, None);

        assert!(
            diagnostics.iter().all(|diagnostic| {
                diagnostic.rule_id != "E3709" || diagnostic.resource_logical_id() != Some("MatchingInstance")
            }),
            "compatible worlds must not be cross-compared: {diagnostics:?}"
        );
        let mismatch = diagnostics
            .iter()
            .find(|diagnostic| {
                diagnostic.rule_id == "E3709" && diagnostic.resource_logical_id() == Some("MismatchingInstance")
            })
            .unwrap_or_else(|| panic!("missing conditional gather finding: {diagnostics:?}"));
        assert_eq!(mismatch.condition_scenario, Some(HashMap::from([("UseEncrypted".to_string(), false)])));
        assert_eq!(mismatch.property_path.as_deref(), Some("Properties.StorageEncrypted"));
        assert_eq!(mismatch.message, "true must equal false");
        assert!(
            !model.exhausted_budget_kinds().contains(&BudgetKind::SchemaScenarioAssignments),
            "reachable gather worlds must stay below the scenario budget"
        );
    }

    #[test]
    fn gather_launch_template_vpc_associations_exclude_only_reachable_matching_worlds() {
        let mut template = json!({
            "Parameters": {
                "UseAssociation": { "Type": "String" },
                "ChooseVpc": { "Type": "String" },
                "ExternalGroup": { "Type": "AWS::EC2::SecurityGroup::Id" }
            },
            "Conditions": {
                "Associate": { "Fn::Equals": [{ "Ref": "UseAssociation" }, "yes"] },
                "ChooseA": { "Fn::Equals": [{ "Ref": "ChooseVpc" }, "A"] }
            },
            "Resources": {
                "VpcA": { "Type": "AWS::EC2::VPC", "Properties": { "CidrBlock": "10.0.0.0/16" }},
                "VpcB": { "Type": "AWS::EC2::VPC", "Properties": { "CidrBlock": "10.1.0.0/16" }},
                "SubnetA": { "Type": "AWS::EC2::Subnet", "Properties": {
                    "VpcId": { "Ref": "VpcA" }, "CidrBlock": "10.0.1.0/24"
                }},
                "GroupB": { "Type": "AWS::EC2::SecurityGroup", "Properties": {
                    "VpcId": { "Ref": "VpcB" }, "GroupDescription": "shared"
                }},
                "Template": { "Type": "AWS::EC2::LaunchTemplate", "Properties": {
                    "LaunchTemplateData": { "NetworkInterfaces": [{
                        "DeviceIndex": 0, "Groups": [{ "Fn::GetAtt": ["GroupB", "GroupId"] }], "SubnetId": { "Ref": "SubnetA" }
                    }]}
                }},
                "Association": { "Type": "AWS::EC2::SecurityGroupVpcAssociation", "Properties": {
                    "GroupId": { "Fn::GetAtt": ["GroupB", "GroupId"] }, "VpcId": { "Ref": "VpcA" }
                }}
            }
        });
        let store = CompiledSchemaStore::new();
        let findings = |template: &serde_json::Value| {
            let model = Arc::new(SemanticModel::from_bytes(template.to_string().as_bytes()).unwrap());
            validate_all_resources(&store, &model, None)
                .into_iter()
                .filter(|diagnostic| diagnostic.rule_id == "E3714")
                .map(|diagnostic| diagnostic.condition_scenario)
                .collect::<Vec<_>>()
        };
        assert!(findings(&template).is_empty());

        template["Resources"]["UnrelatedGroup"] = json!({
            "Type": "AWS::EC2::SecurityGroup",
            "Properties": { "Fn::If": ["ChooseA",
                { "VpcId": { "Ref": "VpcA" }, "GroupDescription": "unrelated group in A" },
                { "VpcId": { "Ref": "VpcB" }, "GroupDescription": "unrelated group in B" }
            ]}
        });
        template["Resources"]["Association"]["Properties"]["GroupId"] =
            json!({ "Fn::GetAtt": ["UnrelatedGroup", "GroupId"] });
        assert_eq!(findings(&template), vec![None], "an association for another group cannot suppress a finding");
        template["Resources"]["Association"]["Properties"]["GroupId"] = json!({ "Ref": "UnrelatedGroup" });
        assert_eq!(findings(&template), vec![None], "Ref preserves the group identity with conditional Properties");
        template["Resources"]["Association"]["Properties"]["GroupId"] = json!({ "Fn::GetAtt": ["GroupB", "GroupId"] });

        template["Resources"]["Association"]["Condition"] = json!("Associate");
        assert_eq!(findings(&template), vec![Some(HashMap::from([("Associate".to_string(), false)]))]);

        template["Resources"]["SecondAssociation"] = json!({
            "Type": "AWS::EC2::SecurityGroupVpcAssociation",
            "Properties": {
                "GroupId": { "Ref": "GroupB" },
                "VpcId": { "Fn::If": ["ChooseA", { "Ref": "VpcA" }, { "Ref": "VpcB" }]}
            }
        });
        assert_eq!(
            findings(&template),
            vec![Some(HashMap::from([("Associate".to_string(), false), ("ChooseA".to_string(), false)]))]
        );
        template["Resources"]["Association"]["Properties"]["GroupId"] = json!({ "Ref": "ExternalGroup" });
        assert_eq!(
            findings(&template),
            vec![Some(HashMap::from([("Associate".to_string(), false), ("ChooseA".to_string(), false)]))],
            "an unknown group may match in the association's active world"
        );
    }

    #[test]
    fn gather_failure_uses_referenced_property_location() {
        let template = json!({
            "Resources": {
                "Group": {
                    "Type": "AWS::AutoScaling::AutoScalingGroup",
                    "Properties": {
                        "MinSize": "2",
                        "MaxSize": "1",
                        "VPCZoneIdentifier": ["subnet-12345678"]
                    }
                },
                "Policy": {
                    "Type": "AWS::AutoScaling::ScalingPolicy",
                    "Properties": {
                        "AutoScalingGroupName": { "Ref": "Group" },
                        "PolicyType": "TargetTrackingScaling",
                        "TargetTrackingConfiguration": {
                            "PredefinedMetricSpecification": {
                                "PredefinedMetricType": "ASGAverageCPUUtilization"
                            },
                            "TargetValue": 50
                        }
                    }
                }
            }

        });
        let model = Arc::new(SemanticModel::from_bytes(template.to_string().as_bytes()).unwrap());
        let diagnostics = validate_all_resources(&CompiledSchemaStore::new(), &model, None);

        let finding = diagnostics
            .iter()
            .find(|diagnostic| diagnostic.rule_id == "E3712")
            .unwrap_or_else(|| panic!("missing target-tracking gather finding: {diagnostics:?}"));
        assert_eq!(finding.resource_logical_id(), Some("Group"));
        assert_eq!(finding.property_path.as_deref(), Some("Properties.MaxSize"));
    }

    #[test]
    fn target_tracking_allows_equal_capacity_bounds() {
        let template = json!({
            "Resources": {
                "Group": {
                    "Type": "AWS::AutoScaling::AutoScalingGroup",
                    "Properties": {
                        "MinSize": "1",
                        "MaxSize": "1",
                        "VPCZoneIdentifier": ["subnet-12345678"]
                    }
                },
                "Policy": {
                    "Type": "AWS::AutoScaling::ScalingPolicy",
                    "Properties": {
                        "AutoScalingGroupName": { "Ref": "Group" },
                        "PolicyType": "TargetTrackingScaling",
                        "TargetTrackingConfiguration": {
                            "PredefinedMetricSpecification": {
                                "PredefinedMetricType": "ASGAverageCPUUtilization"
                            },
                            "TargetValue": 50
                        }
                    }
                }
            }
        });
        let model = Arc::new(SemanticModel::from_bytes(template.to_string().as_bytes()).unwrap());
        let diagnostics = validate_all_resources(&CompiledSchemaStore::new(), &model, None);

        assert!(
            diagnostics.iter().all(|diagnostic| diagnostic.rule_id != "E3712"),
            "CloudFormation accepts target tracking when MinSize equals MaxSize: {diagnostics:?}"
        );
    }

    fn gather_failure_messages(schema: &serde_json::Value, context: &serde_json::Value) -> Vec<String> {
        let resolved = resolve_data_in_schema(schema, context);
        let schema = resolved.get("cfnContext").and_then(|wrapper| wrapper.get("schema")).unwrap_or(&resolved);
        let mut compiled: PropSchema = compile_prop_schema(schema, BuildRefSiblings::Ignore).into();
        enforce_full_branch_conditionals(&mut compiled);
        schema_value_failure_reasons(context, &compiled, &HashMap::new(), 0, "")
            .into_iter()
            .map(|failure| failure.message)
            .collect()
    }

    #[test]
    fn gather_schema_evaluates_data_bounds_nested_conditionals_and_negation() {
        let context = json!({
            "asg": { "MinSize": "2", "MaxSize": "2" },
            "service": { "LaunchType": "FARGATE" },
            "taskDef": { "ContainerDefinitions": [{ "LogConfiguration": { "LogDriver": "json-file" } }] },
            "targetGroup": { "Protocol": "GENEVE" }
        });
        let schema = json!({
            "allOf": [
                {
                    "properties": {
                        "asg": {
                            "properties": {
                                "MaxSize": { "exclusiveMinimum": { "$data": "/asg/MinSize" } }
                            }
                        }
                    }
                },
                {
                    "if": {
                        "properties": {
                            "service": { "properties": { "LaunchType": { "const": "FARGATE" } } }
                        }
                    },
                    "then": {
                        "properties": {
                            "taskDef": {
                                "properties": {
                                    "ContainerDefinitions": {
                                        "items": {
                                            "properties": {
                                                "LogConfiguration": {
                                                    "properties": {
                                                        "LogDriver": { "enum": ["awslogs", "splunk", "awsfirelens"] }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                },
                {
                    "properties": {
                        "targetGroup": { "properties": { "Protocol": { "not": { "const": "GENEVE" } } } }
                    }
                }
            ]
        });

        let failures = gather_failure_messages(&schema, &context);

        assert!(failures.iter().any(|failure| failure.contains("greater than 2")), "{failures:?}");
        assert!(failures.iter().any(|failure| failure.contains("awslogs")), "{failures:?}");
        assert!(failures.iter().any(|failure| failure.contains("must not be one")), "{failures:?}");
    }

    #[test]
    fn gather_schema_unwraps_cfn_context() {
        let context = json!({ "securityGroup": { "VpcId": "vpc-a" }, "subnet": { "VpcId": "vpc-b" } });
        let schema = json!({
            "cfnContext": {
                "functions": [],
                "schema": {
                    "properties": {
                        "securityGroup": {
                            "properties": { "VpcId": { "const": { "$data": "/subnet/VpcId" } } }
                        }
                    }
                }
            }
        });

        let failures = gather_failure_messages(&schema, &context);

        assert_eq!(failures.len(), 1, "{failures:?}");
        assert!(failures[0].contains("vpc-b"), "{failures:?}");
    }

    fn property_names(prefix: &str, count: usize) -> Vec<String> {
        (0..count).map(|index| format!("{prefix}{index}")).collect()
    }

    #[test]
    fn required_property_combinations_accept_exact_cardinality_boundary() {
        let branch = SubSchema {
            required_or: property_names("Or", 16),
            required_xor: property_names("Xor", 16),
            ..Default::default()
        };
        let (combinations, curtailed) = required_property_combinations(&branch, &HashMap::new(), None);
        assert_eq!(combinations.len(), MAX_REQUIRED_PROPERTY_COMBINATIONS);
        assert!(!curtailed, "exactly 16 × 16 combinations must be retained in full");
    }

    #[test]
    fn required_property_combinations_report_one_over_boundary() {
        let branch = SubSchema {
            required_or: property_names("Or", 17),
            required_xor: property_names("Xor", 16),
            ..Default::default()
        };
        let (combinations, curtailed) = required_property_combinations(&branch, &HashMap::new(), None);
        assert_eq!(combinations.len(), MAX_REQUIRED_PROPERTY_COMBINATIONS);
        assert!(curtailed, "17 × 16 combinations must visibly hit the explanation limit");
    }

    #[test]
    fn nested_schema_alternatives_evaluate_each_constraint_once() {
        let schema = json!({ "oneOf": [
            { "anyOf": [{ "const": "ready" }, { "const": "deferred" }] },
            { "const": "complete" }
        ] });
        let compiled: PropSchema = compile_prop_schema(&schema, BuildRefSiblings::Ignore).into();

        for (value, expected) in
            [("ready", ConditionMatchState::ProvenTrue), ("missing", ConditionMatchState::ProvenFalse)]
        {
            SCHEMA_VALUE_VISITS.with(|visits| visits.set(0));
            let evaluation = evaluate_schema_value(&json!(value), &compiled, &HashMap::new(), 0, "Status");
            assert_eq!(evaluation.state, expected);
            assert_eq!(evaluation.reasons.is_empty(), expected == ConditionMatchState::ProvenTrue);
            assert_eq!(SCHEMA_VALUE_VISITS.with(std::cell::Cell::get), 5);
        }
    }

    #[test]
    fn negated_property_names_require_a_proven_match() {
        let schema = json!({ "not": { "propertyNames": { "const": "Label" } } });
        let compiled: PropSchema = compile_prop_schema(&schema, BuildRefSiblings::Ignore).into();
        let value = json!({ "Label": "sample" });
        let definitions = HashMap::new();

        assert_eq!(schema_value_match_state(&value, &compiled, &definitions, 0), ConditionMatchState::ProvenFalse);
        let evaluation = evaluate_schema_value(&value, &compiled, &definitions, MAX_MATCH_DEPTH - 1, "Config");
        assert_eq!(evaluation.state, ConditionMatchState::Unknown);
        assert!(evaluation.reasons.is_empty());
    }

    #[test]
    fn nested_unresolved_markers_keep_negation_and_schema_dependencies_unknown() {
        let value = json!({
            "Trigger": true,
            "Nested": { "__ref": "DeploymentTimeValue" }
        });
        let nested_exclusion = PropSchema {
            not_schema: Some(Box::new(PropSchema { enum_values: vec![json!("excluded")], ..Default::default() })),
            ..Default::default()
        };
        let negated_object =
            PropSchema { properties: HashMap::from([("Nested".to_string(), nested_exclusion)]), ..Default::default() };
        let double_negation = PropSchema { not_schema: Some(Box::new(negated_object)), ..Default::default() };
        assert_eq!(
            schema_value_match_state(&value, &double_negation, &HashMap::new(), 0),
            ConditionMatchState::Unknown
        );

        let mut schema_dependencies = SchemaDependencies::default();
        schema_dependencies.insert(
            "Trigger".to_string(),
            PropSchema {
                properties: HashMap::from([(
                    "Nested".to_string(),
                    PropSchema { prop_type: Some(PropType::Single("string".to_string())), ..Default::default() },
                )]),
                ..Default::default()
            },
        );
        let dependent_schema = PropSchema { schema_dependencies, ..Default::default() };
        assert_eq!(
            schema_value_match_state(&value, &dependent_schema, &HashMap::new(), 0),
            ConditionMatchState::Unknown
        );
    }

    #[test]
    fn null_property_values_are_absent_from_recursive_schema_matching() {
        let definitions = HashMap::new();
        let schemas = [
            PropSchema { boolean_schema: Some(false), ..Default::default() },
            PropSchema {
                not_schema: Some(Box::new(PropSchema { enum_values: vec![json!("excluded")], ..Default::default() })),
                ..Default::default()
            },
            PropSchema {
                one_of: vec![
                    PropSchema { boolean_schema: Some(true), ..Default::default() },
                    PropSchema { boolean_schema: Some(true), ..Default::default() },
                ],
                ..Default::default()
            },
        ];

        for schema in schemas {
            assert_eq!(
                schema_value_match_state(&serde_json::Value::Null, &schema, &definitions, 0),
                ConditionMatchState::ProvenTrue,
                "AWS::NoValue removes the property before any nested schema is evaluated"
            );
        }
    }

    fn mutually_exclusive_item_witness_model(member_count: usize) -> (Arc<SemanticModel>, ItemSlots) {
        let values = (0..member_count).map(|index| format!("v{index:02}")).collect::<Vec<_>>();
        let conditions = values
            .iter()
            .enumerate()
            .map(|(index, value)| format!("  Choice{index:02}: !Equals [!Ref Choice, {value}]"))
            .collect::<Vec<_>>()
            .join("\n");
        let template = format!(
            "Parameters:\n  Choice:\n    Type: String\n    AllowedValues: [{}]\n\
             Conditions:\n{conditions}\n\
             Resources:\n  R:\n    Type: Custom::Resource\n",
            values.join(", ")
        );
        let model = Arc::new(SemanticModel::from_bytes(template.as_bytes()).expect("witness model parses"));
        let optional_members = (0..member_count)
            .map(|index| MemberDecisions::from_presence_literals(&[(format!("Choice{index:02}"), true)]))
            .collect();
        (model, ItemSlots { always_present: 0, optional_members })
    }

    #[test]
    fn item_count_witness_prunes_unsatisfiable_partial_worlds() {
        let (model, mut slots) = mutually_exclusive_item_witness_model(17);
        slots.always_present = 6;
        slots.optional_members.truncate(13);
        match slots.find_violation(&model, ItemCountBound::Maximum(5), &HashMap::new()) {
            WitnessSearch::Found((_, count)) => assert!(count > 5),
            WitnessSearch::NotFound => panic!("six unconditional members always violate maxItems 5"),
            WitnessSearch::BudgetExhausted => {
                panic!("mutually exclusive partial worlds must be pruned before exhausting the witness budget")
            }
        }

        let (model, slots) = mutually_exclusive_item_witness_model(17);
        assert!(
            matches!(
                slots.find_violation(&model, ItemCountBound::Maximum(5), &HashMap::new()),
                WitnessSearch::NotFound
            ),
            "at most one mutually exclusive member can be present, so maxItems 5 cannot be violated"
        );
    }

    #[test]
    fn bundled_e3682_rejects_aurora_exclusive_properties() {
        let store = CompiledSchemaStore::new();
        let schema = store.get("AWS::RDS::DBInstance").expect("RDS DBInstance schema");
        let conditional = schema
            .if_then_else
            .iter()
            .find(|conditional| conditional.diagnostic_rule.as_ref().is_some_and(|rule| rule.rule_id == "E3682"))
            .expect("compiled E3682 conditional");
        let template = json!({
            "Resources": {
                "Cluster": {
                    "Type": "AWS::RDS::DBCluster",
                    "Properties": { "Engine": "aurora-mysql" }
                },
                "Database": {
                    "Type": "AWS::RDS::DBInstance",
                    "Properties": {
                        "Engine": "Aurora-MySQL",
                        "DBClusterIdentifier": { "Ref": "Cluster" },
                        "DBInstanceClass": "db.r6g.large",
                        "AllocatedStorage": "100"
                    }
                }
            }
        });
        let model = Arc::new(SemanticModel::from_bytes(template.to_string().as_bytes()).unwrap());
        let resource = model.resources.get("Database").expect("database resource");
        let actual_keys: Vec<String> = resource.properties.keys().cloned().collect();
        assert_eq!(
            condition_match_state(&conditional.condition, &actual_keys, &model, "Database", &schema.definitions),
            ConditionMatchState::ProvenTrue,
            "the lowercase Aurora engine must select the E3682 branch"
        );
        let properties = model
            .resolve_properties_scenarios("Database")
            .into_iter()
            .next()
            .map(|(value, _)| resolved_value_to_json(&value))
            .expect("resolved Properties value");
        let branch = conditional.then_schema.as_ref().expect("E3682 then branch");
        assert!(
            !schema_value_failure_reasons(&properties, branch, &schema.definitions, 0, KEY_PROPERTIES).is_empty(),
            "AllocatedStorage must violate the selected E3682 branch"
        );

        let diagnostics = validate_all_resources(&store, &model, None);
        assert!(diagnostics.iter().any(|diagnostic| diagnostic.rule_id == "E3682"), "{diagnostics:#?}");
    }
}

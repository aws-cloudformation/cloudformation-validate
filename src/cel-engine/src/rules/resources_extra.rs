use super::EvalContext;
use super::patterns::AMI_ID_RE;
use data_source::rule_data::{PathSegment, ResourcePropertyPath};
use diagnostics::Diagnostic;
use diagnostics::RelatedResource;
use diagnostics::ResourceRef;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, LazyLock};
#[cfg(test)]
use template_model::AWS_REGIONS;
use template_model::coercion::{coerce_port_to_string, coerce_to_bool, coerce_to_integer, coerce_to_string, scalar_eq};
use template_model::consts::{
    EDGE_KIND_GET_ATT, EDGE_KIND_REF, EDGE_KIND_SELECT, FIELD_ATTR, FIELD_KIND, FIELD_MAPPINGS, FIELD_OUTGOING_REFS,
    FIELD_PROPERTIES, FIELD_RESOURCE_TYPE, FIELD_RESOURCES, FIELD_SOURCE_PATH, FIELD_TARGET, FN_IF, FN_JOIN, FN_REF,
    JOIN_PARTIAL_PREFIX, KEY_CREATION_POLICY, KEY_PROPERTIES, KEY_UPDATE_POLICY, PARAM_TYPE_STRING, SUB_PARTIAL_PREFIX,
    TRANSFORM_SERVERLESS, UNRESOLVED_REF_PLACEHOLDER_PREFIX,
};
use template_model::dynamodb::analyze_dynamodb_table_scenarios;
use template_model::event_pattern::event_pattern_violations;
use template_model::fargate::{CPU_UNIT_LABELS, VCPU_SIZES, cpu_is_offered};
use template_model::iam_policy::{inline_identity_policy_document_paths, validate_identity_policy_scenarios};
use template_model::json_document::{JsonKind, json_top_level};
use template_model::lambda_sqs::sqs_event_source_timeout_violations;
use template_model::message::{primary_identifier_conflict_message, render_str_list, render_value};
use template_model::resolved_value::resolved_value_at_path;
use template_model::resolver::{RefKind, ResolvedValue};
use template_model::route_table::duplicate_subnet_associations;
use template_model::vpc_cidr::subnets_outside_vpc;
use template_model::{CAA_RECORD_PATTERN, MARKER_DYNAMIC, MARKER_PARAM_TYPE, MX_RECORD_PATTERN, SourceSpan};
use template_model::{ListMemberScenario, ScenarioStringIdentity, SemanticModel};
use template_model::{hardcoded_az, is_known_region, partition_for_region, region_enums, schedule_expression_errors};
use validation_engine::{make_resource_diagnostic, make_resource_diagnostic_at_source};

static DOMAIN_RE: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(r"^(?:[a-z0-9\*](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9][a-z0-9-]{0,61}[a-z0-9]$")
        .expect("Invalid DOMAIN_RE pattern")
});

static W1030_VPC_RE: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(r"^vpc-(([0-9A-Fa-f]{8})|([0-9A-Fa-f]{17}))$").expect("Invalid W1030_VPC_RE pattern")
});

static TXT_RECORD_RE: LazyLock<regex::Regex> =
    LazyLock::new(|| regex::Regex::new(r#"^("[^"]{1,255}" *)*"[^"]{1,255}"$"#).expect("Invalid TXT_RECORD_RE pattern"));

static CAA_RECORD_RE: LazyLock<regex::Regex> =
    LazyLock::new(|| regex::Regex::new(CAA_RECORD_PATTERN).expect("Invalid CAA_RECORD_RE pattern"));

static MX_RECORD_RE: LazyLock<regex::Regex> =
    LazyLock::new(|| regex::Regex::new(MX_RECORD_PATTERN).expect("Invalid MX_RECORD_RE pattern"));

/// Matches an ARN that already contains a 12-digit account-id segment
/// (`:123456789012:`). A SourceArn with such a segment pins the calling account,
/// so no separate SourceAccount is needed (W3663).
static ARN_HAS_ACCOUNT_RE: LazyLock<regex::Regex> =
    LazyLock::new(|| regex::Regex::new(r":\d{12}:").expect("Invalid ARN_HAS_ACCOUNT_RE pattern"));

/// Matches a reference authored within an `AWS::Lambda::Version`'s `FunctionName`,
/// whether the property sits in a conditional `Properties` block or its value
/// selects between `Fn::If` branches.
static VERSION_FUNCTION_NAME_PATH_RE: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(r"^Properties(\.Fn::If\.[12])*\.FunctionName(\.|$)")
        .expect("Invalid VERSION_FUNCTION_NAME_PATH_RE pattern")
});

/// Converts a `ResourcePropertyPath`'s segments (after the `Properties` prefix)
/// into a dot-separated property path string suitable for `resolve_concrete` and
/// diagnostic anchoring. Wildcard segments are excluded from the prefix because
/// the caller iterates over them explicitly.
///
/// Example: segments `[Properties, BlockDeviceMappings, *, Ebs]` yields
/// `"Properties.BlockDeviceMappings"` — the caller iterates the array and
/// appends `.{idx}.Ebs` per element.
fn property_path_prefix(path: &ResourcePropertyPath) -> String {
    path.segments
        .iter()
        .take_while(|s| !matches!(s, PathSegment::Wildcard))
        .filter_map(|s| match s {
            PathSegment::Literal(l) => Some(l.as_str()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join(".")
}

/// Converts a full `ResourcePropertyPath` to a dot-separated property path
/// string, using `*` for wildcard segments. Suitable for diagnostic path
/// rendering when the complete path is needed.
fn full_property_path(path: &ResourcePropertyPath) -> String {
    path.segments
        .iter()
        .map(|s| match s {
            PathSegment::Literal(l) => l.as_str(),
            PathSegment::Wildcard => "*",
        })
        .collect::<Vec<_>>()
        .join(".")
}

/// Counts the number of wildcard segments in a path.
fn wildcard_count(path: &ResourcePropertyPath) -> usize {
    path.segments.iter().filter(|s| matches!(s, PathSegment::Wildcard)).count()
}

/// Navigates a dot-separated property path through a JSON value, returning the
/// leaf value if every segment resolves. Returns `None` if any segment is missing.
fn navigate_json_path<'a>(value: &'a serde_json::Value, dot_path: &str) -> Option<&'a serde_json::Value> {
    let mut current = value;
    for seg in dot_path.split('.') {
        if seg.is_empty() {
            continue;
        }
        current = current.get(seg)?;
    }
    Some(current)
}

/// Renders a resolved value to JSON while preserving `Fn::If` structure as
/// `{"Fn::If": [condition, then, else]}`, so callers can enumerate both branches
/// of a conditional. `resolved_to_json_best_effort` collapses a conditional to
/// its true branch, which hides the false branch from branch-sensitive checks
/// (e.g. CodePipeline artifact counts). References/dynamics render as null.
fn resolved_to_json_preserving_conditionals(rv: &ResolvedValue) -> serde_json::Value {
    match rv {
        ResolvedValue::Concrete { value: v } => v.0.clone(),
        ResolvedValue::List { items } => {
            serde_json::Value::Array(items.iter().map(resolved_to_json_preserving_conditionals).collect())
        }
        ResolvedValue::Map { entries } => {
            let mut map = serde_json::Map::new();
            for e in entries {
                map.insert(e.key.clone(), resolved_to_json_preserving_conditionals(&e.value));
            }
            serde_json::Value::Object(map)
        }
        ResolvedValue::Conditional { condition, if_true, if_false } => serde_json::json!({
            "Fn::If": [
                condition.clone(),
                resolved_to_json_preserving_conditionals(if_true),
                resolved_to_json_preserving_conditionals(if_false),
            ]
        }),
        ResolvedValue::Enum { variants } => {
            for v in variants {
                if let ResolvedValue::Concrete { value: c } = v {
                    return c.0.clone();
                }
            }
            serde_json::Value::Null
        }
        ResolvedValue::Reference { target, .. } => serde_json::json!({ (FN_REF): target }),
        ResolvedValue::Dynamic { .. } | ResolvedValue::TypedDynamic { .. } => serde_json::Value::Null,
    }
}

/// Enumerates the possible element counts of a CodePipeline artifact list.
/// The list may be a plain array (one count) or an `Fn::If` whose two branches
/// each contribute a count; nested `Fn::If`s recurse. A missing/`AWS::NoValue`
/// branch counts as 0. The result is sorted and deduped so identical branch
/// counts are checked once. Returns `[0]` when the value is absent.
fn artifact_count_scenarios(value: Option<&serde_json::Value>) -> Vec<usize> {
    let mut counts = BTreeSet::new();
    fn walk(value: Option<&serde_json::Value>, out: &mut BTreeSet<usize>) {
        match value {
            None => {
                out.insert(0);
            }
            Some(serde_json::Value::Array(a)) => {
                out.insert(a.len());
            }
            Some(serde_json::Value::Object(o)) if o.len() == 1 && o.contains_key("Fn::If") => {
                // Fn::If: [condition, then, else] - enumerate both value branches.
                if let Some(branches) = o.get("Fn::If").and_then(|v| v.as_array()) {
                    walk(branches.get(1), out);
                    walk(branches.get(2), out);
                }
            }
            // AWS::NoValue (a Ref object) or any non-array scalar contributes no
            // artifacts.
            Some(_) => {
                out.insert(0);
            }
        }
    }
    walk(value, &mut counts);
    counts.into_iter().collect()
}

/// Collects `(block_device_mapping_path, ebs_object)` pairs for a resource,
/// following the `<prefix>` array and, for SpotFleet, the nested
/// `SpotFleetRequestConfigData.LaunchSpecifications[*].BlockDeviceMappings`. The
/// returned path is relative to the resource so a diagnostic can anchor at the
/// specific mapping's `Ebs.Iops`.
fn ebs_block_device_mappings(m: &SemanticModel, rid: &str, prefix: &str) -> Vec<(String, serde_json::Value)> {
    let mut out = Vec::new();
    if let Some(serde_json::Value::Array(mappings)) = resolve_concrete(m, rid, prefix) {
        for (idx, mapping) in mappings.iter().enumerate() {
            if let Some(ebs) = mapping.get("Ebs") {
                out.push((format!("{}.{}", prefix, idx), ebs.clone()));
            }
        }
    }
    out
}

/// Whether a Lambda runtime supports SnapStart, based on rule-tables data.
/// A runtime is supported if it starts with one of the configured prefixes
/// AND is not in the explicitly unsupported prefix/runtime lists.
fn snapstart_runtime_supported(
    runtime: &str,
    runtime_prefixes: &[String],
    unsupported_runtime_prefixes: &[String],
    unsupported_runtimes: &[String],
) -> bool {
    if !runtime_prefixes.iter().any(|prefix| runtime.starts_with(prefix.as_str())) {
        return false;
    }
    if unsupported_runtime_prefixes.iter().any(|prefix| runtime.starts_with(prefix.as_str())) {
        return false;
    }
    !unsupported_runtimes.iter().any(|r| r == runtime)
}

const SNAPSTART_APPLY_ON_PATH: &str = "Properties.SnapStart.ApplyOn";
const SNAPSTART_PUBLISHED_VERSIONS: &str = "PublishedVersions";
const LAMBDA_VERSION_TYPE: &str = "AWS::Lambda::Version";
const LAMBDA_FUNCTION_RESOURCE_TYPES: [&str; 2] = ["AWS::Lambda::Function", "AWS::Serverless::Function"];
const LAMBDA_LOG_LEVEL_PROPERTIES: [&str; 2] = ["ApplicationLogLevel", "SystemLogLevel"];
const LAMBDA_LOGGING_CONFIG_PROPERTY: &str = "LoggingConfig";
const LAMBDA_LOG_FORMAT_PROPERTY: &str = "LogFormat";
const LAMBDA_TEXT_LOG_FORMAT: &str = "Text";
const SNS_LAMBDA_ENDPOINT_RESOURCE_TYPES: [&str; 2] = ["AWS::Lambda::Function", "AWS::Lambda::Alias"];

/// A reference's branch context lists the `Fn::If` conditions enclosing it,
/// separated by commas, with a false branch marked by a leading `!`.
const BRANCH_CONTEXT_SEPARATOR: char = ',';
const FALSE_BRANCH_PREFIX: char = '!';

/// SnapStart only takes effect on a published function version. Each reachable
/// scenario that enables it is reported at its authored `ApplyOn` value unless a
/// version publishing the function can be created in that same scenario.
fn snapstart_without_published_version(m: &SemanticModel, function_id: &str) -> Vec<Diagnostic> {
    let published_versions = published_version_scenarios(m, function_id);
    let unpublished_source_paths: BTreeSet<String> = m
        .resolve_scenarios_json_shared(function_id, SNAPSTART_APPLY_ON_PATH)
        .iter()
        .filter(|(apply_on, conditions)| {
            apply_on.as_str() == Some(SNAPSTART_PUBLISHED_VERSIONS)
                && scenario_is_reachable(m, function_id, conditions)
                && !scenario_overlaps_any(m, function_id, conditions, &published_versions)
        })
        .map(|(_, conditions)| scenario_source_path_or_effective(m, function_id, SNAPSTART_APPLY_ON_PATH, conditions))
        .collect();
    unpublished_source_paths
        .iter()
        .map(|source_path| {
            make_resource_diagnostic_at_source(
                "W2530",
                "SnapStart is enabled but no AWS::Lambda::Version resource is attached",
                m,
                function_id,
                SNAPSTART_APPLY_ON_PATH,
                source_path,
                Some("Add an AWS::Lambda::Version resource that references this function"),
            )
        })
        .collect()
}

/// The condition assignments under which an `AWS::Lambda::Version` publishes a
/// version of `function_id`: the version is created and its `FunctionName`
/// refers to the function. A reference from anywhere else in a version, such as
/// `DependsOn` or `Description`, publishes nothing.
fn published_version_scenarios(m: &SemanticModel, function_id: &str) -> Vec<HashMap<String, bool>> {
    let mut scenarios: Vec<HashMap<String, bool>> = m
        .graph
        .incoming(function_id)
        .into_iter()
        .filter(|edge| {
            m.resources.get(&edge.source_resource).is_some_and(|source| source.resource_type == LAMBDA_VERSION_TYPE)
                && VERSION_FUNCTION_NAME_PATH_RE.is_match(&edge.source_path)
        })
        .filter_map(|edge| reference_activation_conditions(m, &edge.source_resource, edge.condition_context.as_deref()))
        .collect();

    if let Some(function_name_identity) = m.value_identity(function_id, "Properties.FunctionName") {
        scenarios.extend(m.resources_of_type(LAMBDA_VERSION_TYPE).iter().filter_map(|version_id| {
            (m.value_identity(version_id, "Properties.FunctionName").as_ref() == Some(&function_name_identity))
                .then(|| reference_activation_conditions(m, version_id, None))
                .flatten()
        }));
    }
    scenarios.sort_by_key(canonical_condition_assignment);
    scenarios.dedup();
    scenarios
}

fn canonical_condition_assignment(conditions: &HashMap<String, bool>) -> Vec<(String, bool)> {
    let mut assignment: Vec<(String, bool)> =
        conditions.iter().map(|(condition, value)| (condition.clone(), *value)).collect();
    assignment.sort_unstable();
    assignment
}

fn lambda_log_level_format_diagnostics(model: &SemanticModel) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    for resource_type in LAMBDA_FUNCTION_RESOURCE_TYPES {
        for resource_id in model.resources_of_type(resource_type) {
            let log_format_path = format!("Properties.{LAMBDA_LOGGING_CONFIG_PROPERTY}.{LAMBDA_LOG_FORMAT_PROPERTY}");
            let has_literal_text_log_format = model
                .resolve_scenarios_json_shared(resource_id, &log_format_path)
                .iter()
                .any(|(log_format, conditions)| {
                    conditions.is_empty() && log_format.as_str() == Some(LAMBDA_TEXT_LOG_FORMAT)
                });
            if model.is_from_intrinsic(resource_id, &log_format_path) || !has_literal_text_log_format {
                continue;
            }

            let Some(level_property) = LAMBDA_LOG_LEVEL_PROPERTIES.into_iter().find(|level_property| {
                model
                    .has_property(resource_id, &format!("Properties.{LAMBDA_LOGGING_CONFIG_PROPERTY}.{level_property}"))
            }) else {
                continue;
            };
            let property_path = format!("Properties.{LAMBDA_LOGGING_CONFIG_PROPERTY}.{level_property}");
            diagnostics.push(make_resource_diagnostic(
                "E3696",
                &format!("{level_property} is not supported when LoggingConfig.LogFormat is 'Text'"),
                model,
                resource_id,
                &property_path,
                Some(&format!("Set LoggingConfig.LogFormat to 'JSON' or remove {level_property}")),
            ));
        }
    }
    diagnostics
}

/// The conditions under which a reference is active: the `Fn::If` branches it is
/// authored in and the condition that creates its resource. `None` when they
/// contradict each other, so the reference is never active.
fn reference_activation_conditions(
    m: &SemanticModel,
    resource_id: &str,
    branch_context: Option<&str>,
) -> Option<HashMap<String, bool>> {
    let branch_literals = branch_context
        .into_iter()
        .flat_map(|context| context.split(BRANCH_CONTEXT_SEPARATOR))
        .filter(|literal| !literal.is_empty())
        .map(|literal| match literal.strip_prefix(FALSE_BRANCH_PREFIX) {
            Some(condition) => (condition, false),
            None => (literal, true),
        });
    let creation_literal = m
        .resources
        .get(resource_id)
        .and_then(|resource| resource.condition.as_deref())
        .map(|condition| (condition, true));
    let mut conditions = HashMap::new();
    for (condition, value) in branch_literals.chain(creation_literal) {
        if conditions.insert(condition.to_string(), value).is_some_and(|previous| previous != value) {
            return None;
        }
    }
    Some(conditions)
}

fn resolve_all_json(m: &SemanticModel, rid: &str, path: &str) -> Vec<serde_json::Value> {
    let rv = m.resolve_deep(rid, path).or_else(|| m.resolve(rid, path).cloned());
    let Some(rv) = rv else { return vec![] };
    collect_concrete_values(&rv)
}

fn collect_concrete_values(rv: &ResolvedValue) -> Vec<serde_json::Value> {
    match rv {
        ResolvedValue::Concrete { value: v } => vec![v.0.clone()],
        ResolvedValue::List { items } => {
            vec![serde_json::Value::Array(items.iter().map(resolved_to_json_best_effort).collect())]
        }
        ResolvedValue::Conditional { if_true, if_false, .. } => {
            let mut vals = collect_concrete_values(if_true);
            vals.extend(collect_concrete_values(if_false));
            vals
        }
        _ => {
            let v = resolved_to_json_best_effort(rv);
            if v.is_null() { vec![] } else { vec![v] }
        }
    }
}

/// A concrete HealthCheckPort value as a comparable string, or `None` when the
/// value is not a scalar (an opaque Ref/dynamic reference renders as an object
/// or null and must not be treated as a fixed port). Numbers stringify so an
/// unquoted `8080` and a quoted `"8080"` compare equal.
fn health_check_port_scalar(value: &serde_json::Value) -> Option<String> {
    match value {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn sqs_event_source_timeout_diagnostics(model: &SemanticModel) -> Vec<Diagnostic> {
    sqs_event_source_timeout_violations(model)
        .into_iter()
        .map(|violation| {
            make_resource_diagnostic(
                "E3505",
                &violation.message,
                model,
                &violation.queue_id,
                "Properties.VisibilityTimeout",
                Some(&violation.suggested_fix),
            )
        })
        .collect()
}

fn event_pattern_diagnostics(model: &SemanticModel) -> Vec<Diagnostic> {
    event_pattern_violations(model)
        .into_iter()
        .map(|violation| {
            make_resource_diagnostic(
                "E9014",
                &violation.message,
                model,
                &violation.resource_id,
                &violation.property_path,
                Some(&violation.suggested_fix),
            )
        })
        .collect()
}

fn resolve_concrete(m: &SemanticModel, rid: &str, path: &str) -> Option<serde_json::Value> {
    if let Some(resolved) = m.resolve_deep(rid, path).or_else(|| m.resolve(rid, path).cloned()) {
        return match resolved {
            ResolvedValue::Concrete { value: v } => Some(v.into_inner()),
            _ => None,
        };
    }
    // `Properties` wrapped in `Fn::If` stores values only under the synthetic
    // branch path - fall back to scenario resolution so rules that look up
    // properties by name still see per-branch values.
    let scenarios = m.resolve_scenarios_json(rid, path);
    scenarios.into_iter().next().map(|(v, _)| v)
}

/// Number of items in a list-valued property. Known even when the items are
/// references to other resources, which concrete resolution cannot produce;
/// unknown (`None`) when the whole list is a reference or conditional.
fn resolved_item_count(m: &SemanticModel, rid: &str, path: &str) -> Option<usize> {
    resolved_list_items(m, rid, path).map(|items| items.len())
}

/// The items of a list-valued property, rendered best-effort so that items
/// containing references are still visible to rules that only read their
/// literal members. `None` when the whole list is a reference or conditional.
fn resolved_list_items(m: &SemanticModel, rid: &str, path: &str) -> Option<Vec<serde_json::Value>> {
    match m.resolve_deep(rid, path).or_else(|| m.resolve(rid, path).cloned())? {
        ResolvedValue::Concrete { value } => value.as_array().cloned(),
        ResolvedValue::List { items } => Some(items.iter().map(resolved_to_json_best_effort).collect()),
        _ => None,
    }
}

const ALB_MINIMUM_SUBNETS: usize = 2;

const ALB_SUBNET_MINIMUM_MESSAGES: [(&str, &str); 2] = [
    ("Subnets", "Application load balancer requires at least 2 subnets"),
    ("SubnetMappings", "Application load balancer requires at least 2 subnet mappings"),
];

/// A load balancer without a Type is an application load balancer. A Type that
/// is present but does not resolve to a string (a parameter reference) is left
/// alone rather than assumed.
fn alb_is_application_type(m: &SemanticModel, rid: &str) -> bool {
    if !m.has_property(rid, "Type") {
        return true;
    }
    resolve_concrete(m, rid, "Properties.Type").as_ref().and_then(|v| v.as_str()) == Some("application")
}

/// The keys of a Stage method setting that configure caching, logging, metrics
/// or throttling. Once any of them is present, API Gateway resolves the
/// setting's ResourcePath as an absolute path, so it must start with '/'.
const STAGE_METHOD_SETTING_KEYS: [&str; 8] = [
    "CacheDataEncrypted",
    "CacheTtlInSeconds",
    "CachingEnabled",
    "DataTraceEnabled",
    "LoggingLevel",
    "MetricsEnabled",
    "ThrottlingBurstLimit",
    "ThrottlingRateLimit",
];

fn stage_method_setting_configures_something(setting: &serde_json::Value) -> bool {
    STAGE_METHOD_SETTING_KEYS.iter().any(|key| setting.get(key).is_some_and(|value| !value.is_null()))
}

/// Enhanced Monitoring on a DB cluster is configured by two properties that
/// only work together: a MonitoringRoleArn is used only when MonitoringInterval
/// is greater than 0, and a non-zero interval needs a role to publish with.
const DBCLUSTER_MONITORING_MESSAGE: &str =
    "MonitoringRoleArn and a MonitoringInterval greater than 0 must be specified together";

/// The property path an inconsistent monitoring configuration is reported at,
/// or `None` when the configuration is consistent or not decidable.
fn dbcluster_monitoring_mismatch_path(m: &SemanticModel, rid: &str) -> Option<&'static str> {
    let has_role = m.has_property(rid, "MonitoringRoleArn");
    let has_interval = m.has_property(rid, "MonitoringInterval");
    let interval = resolve_concrete(m, rid, "Properties.MonitoringInterval").as_ref().and_then(coerce_to_integer);
    match (has_role, has_interval, interval) {
        (true, false, _) => Some(KEY_PROPERTIES),
        (true, true, Some(interval)) if interval <= 0 => Some("Properties.MonitoringInterval"),
        (false, true, Some(interval)) if interval > 0 => Some(KEY_PROPERTIES),
        _ => None,
    }
}

/// Runs the shared identity-policy structural validator against a resolved
/// document and converts its findings into engine diagnostics. The `substituted`
/// set is derived from the reference graph: any outgoing edge whose source_path
/// is a descendant of the document path identifies a value produced by resolving
/// an intrinsic rather than being authored literally.
fn push_identity_policy_findings(
    out: &mut Vec<Diagnostic>,
    model: &SemanticModel,
    resource_id: &str,
    document_path: &str,
) {
    for finding in validate_identity_policy_scenarios(model, resource_id, document_path) {
        let effective_path = if finding.path.is_empty() {
            document_path.to_string()
        } else {
            format!("{}.{}", document_path, finding.path)
        };
        // Use the authored source_path (branch-qualified) for span resolution
        // when available, falling back to the effective path.
        let source_path = if finding.source_path.is_empty() { effective_path.clone() } else { finding.source_path };
        out.push(make_resource_diagnostic_at_source(
            "E3510",
            &finding.message,
            model,
            resource_id,
            &effective_path,
            &source_path,
            None,
        ));
    }
}

pub(super) fn scenario_is_reachable(m: &SemanticModel, resource_id: &str, conditions: &HashMap<String, bool>) -> bool {
    let mut assumptions: Vec<(String, bool)> = conditions.iter().map(|(name, value)| (name.clone(), *value)).collect();
    if let Some(resource_condition) = m.resources.get(resource_id).and_then(|resource| resource.condition.as_ref()) {
        match conditions.get(resource_condition) {
            Some(false) => return false,
            Some(true) => {}
            None => assumptions.push((resource_condition.clone(), true)),
        }
    }
    assumptions.is_empty() || m.conditions.is_satisfiable(&assumptions)
}

pub(super) fn merge_reachable_scenario_conditions(
    model: &SemanticModel,
    resource_id: &str,
    left: &HashMap<String, bool>,
    right: &HashMap<String, bool>,
) -> Option<HashMap<String, bool>> {
    let mut combined = left.clone();
    for (condition, value) in right {
        if combined.get(condition).is_some_and(|existing| existing != value) {
            return None;
        }
        combined.insert(condition.clone(), *value);
    }
    scenario_is_reachable(model, resource_id, &combined).then_some(combined)
}

fn scenario_conditions_overlap(
    model: &SemanticModel,
    resource_id: &str,
    left: &HashMap<String, bool>,
    right: &HashMap<String, bool>,
) -> bool {
    merge_reachable_scenario_conditions(model, resource_id, left, right).is_some()
}

fn scenario_overlaps_any(
    model: &SemanticModel,
    resource_id: &str,
    conditions: &HashMap<String, bool>,
    applicable_scenarios: &[HashMap<String, bool>],
) -> bool {
    applicable_scenarios
        .iter()
        .any(|applicable| scenario_conditions_overlap(model, resource_id, conditions, applicable))
}

pub(super) fn fargate_condition_scenarios(model: &SemanticModel, resource_id: &str) -> Vec<HashMap<String, bool>> {
    model
        .resolve_scenarios_json(resource_id, "Properties.RequiresCompatibilities")
        .into_iter()
        .filter_map(|(value, conditions)| {
            let is_fargate = value
                .as_array()
                .is_some_and(|compatibilities| compatibilities.iter().any(|item| item.as_str() == Some("FARGATE")));
            (is_fargate && scenario_is_reachable(model, resource_id, &conditions)).then_some(conditions)
        })
        .collect()
}

pub(super) fn scenario_has_effective_property(properties: &ResolvedValue, property_name: &str) -> bool {
    match properties {
        ResolvedValue::Concrete { value } => {
            value.get(property_name).is_some_and(|property_value| !property_value.is_null())
        }
        ResolvedValue::Map { entries } => entries.iter().any(|entry| {
            entry.key == property_name && !matches!(&entry.value, ResolvedValue::Concrete { value } if value.is_null())
        }),
        _ => false,
    }
}

fn resolved_to_route53_scenario_json(value: &ResolvedValue) -> serde_json::Value {
    match value {
        ResolvedValue::Concrete { value } => value.0.clone(),
        ResolvedValue::List { items } => {
            serde_json::Value::Array(items.iter().map(resolved_to_route53_scenario_json).collect())
        }
        ResolvedValue::Map { entries } => serde_json::Value::Object(
            entries.iter().map(|entry| (entry.key.clone(), resolved_to_route53_scenario_json(&entry.value))).collect(),
        ),
        ResolvedValue::Enum { variants } => variants
            .iter()
            .find_map(|variant| match variant {
                ResolvedValue::Concrete { value } => Some(value.0.clone()),
                _ => None,
            })
            .unwrap_or(serde_json::Value::Null),
        ResolvedValue::Conditional { if_true, .. } => resolved_to_route53_scenario_json(if_true),
        ResolvedValue::Reference { target, .. } => serde_json::json!({(FN_REF): target}),
        ResolvedValue::Dynamic { reason } => serde_json::json!({(MARKER_DYNAMIC): reason}),
        ResolvedValue::TypedDynamic { reason, param_type } => {
            serde_json::json!({(MARKER_DYNAMIC): reason, (MARKER_PARAM_TYPE): param_type})
        }
    }
}

fn scenario_property_json(properties: &ResolvedValue, property_name: &str) -> Option<serde_json::Value> {
    match properties {
        ResolvedValue::Concrete { value } => {
            value.get(property_name).filter(|property_value| !property_value.is_null()).cloned()
        }
        ResolvedValue::Map { entries } => {
            let property_value = &entries.iter().find(|entry| entry.key == property_name)?.value;
            if matches!(property_value, ResolvedValue::Concrete { value } if value.is_null()) {
                None
            } else {
                Some(resolved_to_route53_scenario_json(property_value))
            }
        }
        _ => None,
    }
}

fn scenario_source_path_or_effective(
    m: &SemanticModel,
    resource_id: &str,
    effective_path: &str,
    conditions: &HashMap<String, bool>,
) -> String {
    m.scenario_source_path(resource_id, effective_path, conditions).unwrap_or_else(|| effective_path.to_string())
}

fn route53_record_value_message(record_type: &str, record: &str) -> Option<String> {
    match record_type {
        "A" if record.parse::<Ipv4Addr>().is_err() => {
            Some(format!("'{}' is not a valid IPv4 address for record type 'A'", record))
        }
        "AAAA" if record.parse::<Ipv6Addr>().is_err() => {
            Some(format!("'{}' is not a valid IPv6 address for record type 'AAAA'", record))
        }
        "TXT" if !TXT_RECORD_RE.is_match(record) => {
            Some(format!("TXT record value '{}' must be enclosed in double quotes", record))
        }
        "CAA" if !CAA_RECORD_RE.is_match(record) => {
            Some(format!("CAA record value '{}' must match format: flag tag 'value'", record))
        }
        "MX" if !MX_RECORD_RE.is_match(record) => {
            Some(format!("MX record value '{}' must match format: priority domain", record))
        }
        _ => None,
    }
}

fn route53_cname_multiple_record_source_paths(
    model: &SemanticModel,
    resource_id: &str,
    base_conditions: &HashMap<String, bool>,
    type_scenarios: &[(serde_json::Value, HashMap<String, bool>)],
    records_path: &str,
) -> BTreeSet<String> {
    let mut source_paths = BTreeSet::new();
    for (record_type, type_conditions) in type_scenarios {
        if record_type.as_str() != Some("CNAME") {
            continue;
        }
        let Some(base_and_type) =
            merge_reachable_scenario_conditions(model, resource_id, base_conditions, type_conditions)
        else {
            continue;
        };
        source_paths.extend(model.list_member_pair_source_paths(resource_id, records_path, &base_and_type));
    }
    source_paths
}

fn push_route53_record_member_diagnostics(
    diagnostics: &mut Vec<Diagnostic>,
    model: &SemanticModel,
    resource_id: &str,
    base_conditions: &HashMap<String, bool>,
    type_scenarios: &[(serde_json::Value, HashMap<String, bool>)],
    member_scenarios: &[ListMemberScenario],
    records_path: &str,
) {
    let mut reported_values = HashSet::new();
    for (record_type, type_conditions) in type_scenarios {
        let Some(record_type) = record_type.as_str() else {
            continue;
        };
        let Some(base_and_type) =
            merge_reachable_scenario_conditions(model, resource_id, base_conditions, type_conditions)
        else {
            continue;
        };
        for member in member_scenarios {
            let Some(conditions) =
                merge_reachable_scenario_conditions(model, resource_id, &base_and_type, &member.conditions)
            else {
                continue;
            };
            let record_value = resolved_to_route53_scenario_json(&member.value);
            let Some(record) = record_value.as_str() else {
                continue;
            };
            let Some(message) = route53_record_value_message(record_type, record) else {
                continue;
            };
            let property_path = format!("{}.{}", records_path, member.index);
            let source_path = scenario_source_path_or_effective(model, resource_id, &property_path, &conditions);
            if !reported_values.insert((property_path.clone(), source_path.clone(), message.clone())) {
                continue;
            }
            diagnostics.push(make_resource_diagnostic_at_source(
                "E3023",
                &message,
                model,
                resource_id,
                &property_path,
                &source_path,
                None,
            ));
        }
    }

    for source_path in
        route53_cname_multiple_record_source_paths(model, resource_id, base_conditions, type_scenarios, records_path)
    {
        diagnostics.push(make_resource_diagnostic_at_source(
            "E3023",
            "CNAME records must have at most 1 ResourceRecord",
            model,
            resource_id,
            records_path,
            &source_path,
            None,
        ));
    }
}

/// The authored JSON form of a resource property, reconstructed from the resolved
/// value: `{"Ref": target}` for a `Ref`, `{"Fn::GetAtt": [target, attr]}` for a
/// `GetAtt`, or the literal for a concrete value. A `Ref` to a parameter resolves
/// to a dynamic value rather than a reference, so the reference graph is consulted
/// to recover the authored `Ref`/`GetAtt`. `None` when the property is absent or
/// its form is not one of these (e.g. an opaque function). Used to compare and
/// render `RestApiId` values as the author wrote them.
fn authored_form(m: &SemanticModel, rid: &str, path: &str) -> Option<serde_json::Value> {
    match m.resolve(rid, path) {
        Some(ResolvedValue::Reference { target, kind }) => {
            return authored_ref_form(target, kind);
        }
        Some(ResolvedValue::Concrete { value }) => return Some(value.0.clone()),
        _ => {}
    }
    // A Ref/GetAtt to a parameter (or another unresolved target) is a dynamic
    // value; recover the authored form from the reference graph edge anchored at
    // this property path.
    let prop_path = path.strip_prefix("Properties.").unwrap_or(path);
    let edge = m.graph.outgoing(rid).into_iter().find(|e| {
        e.source_path == path || e.source_path == prop_path || e.source_path == format!("Properties.{}", prop_path)
    })?;
    authored_ref_form(&edge.target, &edge.kind)
}

fn authored_ref_form(target: &str, kind: &RefKind) -> Option<serde_json::Value> {
    match kind {
        RefKind::Ref => Some(serde_json::json!({ FN_REF: target })),
        RefKind::GetAtt { attr } => Some(serde_json::json!({ "Fn::GetAtt": [target, attr] })),
        _ => None,
    }
}

/// Whether a Method's `RestApiId` and its Authorizer's `RestApiId` refer to
/// different REST APIs. Identity is compared first: two values that follow to the
/// same resource are equal even when authored differently (e.g. `Ref RestApi` and
/// `Fn::GetAtt RestApi.RestApiId` both resolve to that API). When either side is
/// not a reference to a resource (a literal id or a `Ref` to a parameter), the
/// authored values are compared structurally, matching how CloudFormation would
/// treat them at deploy time. A side whose value is absent is treated as
/// non-conflicting (a missing required `RestApiId` is reported elsewhere).
fn rest_api_ids_conflict(m: &SemanticModel, method_name: &str, authorizer_name: &str) -> bool {
    let method_target = m.follow_ref(method_name, "Properties.RestApiId");
    let authorizer_target = m.follow_ref(authorizer_name, "Properties.RestApiId");
    if let (Some(mt), Some(at)) = (method_target, authorizer_target) {
        return mt != at;
    }
    match (
        authored_form(m, method_name, "Properties.RestApiId"),
        authored_form(m, authorizer_name, "Properties.RestApiId"),
    ) {
        (Some(m_val), Some(a_val)) => m_val != a_val,
        // A missing RestApiId on either side is not a mismatch to report here.
        _ => false,
    }
}

/// Whether an S3 bucket has an *effective* OwnershipControls configuration: the
/// `OwnershipControls.Rules` array is present with at least one entry. An absent
/// `OwnershipControls`, an absent `Rules`, or an empty `Rules: []` is not
/// effective (S3 Object Ownership defaults to BucketOwnerEnforced, which disables
/// ACLs, so an `AccessControl` value would be ignored). The schema requires at
/// least one entry in `Rules` (`minItems: 1`).
fn has_effective_ownership_controls(m: &SemanticModel, rid: &str) -> bool {
    resolve_concrete(m, rid, "Properties.OwnershipControls.Rules")
        .as_ref()
        .and_then(|v| v.as_array().map(|rules| !rules.is_empty()))
        .unwrap_or(false)
}

fn is_valid_cidr_strict(s: &str) -> bool {
    s.parse::<ipnetwork::IpNetwork>()
        .map(|net| match net {
            ipnetwork::IpNetwork::V4(n) => {
                let ip: u32 = n.ip().into();
                let mask = !0u32 << (32 - n.prefix()) as u32;
                ip & !mask == 0
            }
            ipnetwork::IpNetwork::V6(_) => true,
        })
        .unwrap_or(false)
}

/// FromPort/ToPort form an ordered port range only for the TCP and UDP
/// protocols (named case-insensitively or by IP protocol number 6/17). For
/// icmp/icmpv6 the two fields carry the ICMP type and code, where -1 is a
/// wildcard, and every other protocol ignores the ports entirely, so no
/// ordering constraint applies.
fn sg_protocol_has_ordered_port_range(protocol: Option<&serde_json::Value>) -> bool {
    match protocol.and_then(coerce_to_string) {
        Some(proto) => {
            proto.eq_ignore_ascii_case("tcp") || proto.eq_ignore_ascii_case("udp") || proto == "6" || proto == "17"
        }
        None => false,
    }
}

const SG_INVERTED_PORT_RANGE_FIX: &str = "Set FromPort to a value less than or equal to ToPort";

fn sg_inverted_port_range_message(from_port: i64, to_port: i64) -> String {
    format!("FromPort {} is greater than ToPort {}", from_port, to_port)
}

/// The `(FromPort, ToPort)` pair when the protocol's ports form an ordered
/// range, both resolve to integers, and the range is inverted. A port of `-1`
/// stands for every port rather than a position in the range, so a pair with one
/// is left to the rule that requires both ends to agree.
fn sg_inverted_port_range(
    protocol: Option<&serde_json::Value>,
    from_port: Option<&serde_json::Value>,
    to_port: Option<&serde_json::Value>,
) -> Option<(i64, i64)> {
    if !sg_protocol_has_ordered_port_range(protocol) {
        return None;
    }
    let from_port = from_port.and_then(coerce_to_integer)?;
    let to_port = to_port.and_then(coerce_to_integer)?;
    if from_port == ALL_PORTS || to_port == ALL_PORTS {
        return None;
    }
    (from_port > to_port).then_some((from_port, to_port))
}

const S3_LIFECYCLE_OBJECT_SIZE_RESOURCE_TYPES: [&str; 2] = ["AWS::S3::Bucket", "AWS::S3Express::DirectoryBucket"];

const S3_LIFECYCLE_EMPTY_OBJECT_SIZE_RANGE_FIX: &str =
    "Set ObjectSizeLessThan to a value greater than ObjectSizeGreaterThan";

fn s3_lifecycle_empty_object_size_range_message(greater_than: i64, less_than: i64) -> String {
    format!("ObjectSizeLessThan {} must be greater than ObjectSizeGreaterThan {}", less_than, greater_than)
}

/// S3 applies a lifecycle rule only to objects strictly larger than
/// ObjectSizeGreaterThan and strictly smaller than ObjectSizeLessThan, and
/// rejects a rule whose range is empty. Sizes are usually authored as strings,
/// so they are compared as coerced integers rather than lexically.
fn s3_lifecycle_empty_object_size_range(
    greater_than: Option<&serde_json::Value>,
    less_than: Option<&serde_json::Value>,
) -> Option<(i64, i64)> {
    let greater_than = greater_than.and_then(coerce_to_integer)?;
    let less_than = less_than.and_then(coerce_to_integer)?;
    (greater_than >= less_than).then_some((greater_than, less_than))
}

/// A size sourced from a parameter or intrinsic can vary at deployment, so a
/// parameter default or one branch of a condition is not folded into the
/// comparison.
fn s3_lifecycle_object_size_is_literal(model: &SemanticModel, resource_id: &str, path: &str) -> bool {
    !model.is_from_parameter(resource_id, path) && !model.is_from_intrinsic(resource_id, path)
}

const S3_LIFECYCLE_DUPLICATE_STORAGE_CLASS_FIX: &str =
    "Keep only one transition per storage class in each lifecycle rule";

const S3_LIFECYCLE_DUPLICATE_TAG_KEY_FIX: &str = "Use each tag key at most once per lifecycle rule";

const S3_LIFECYCLE_DUPLICATE_RULE_ID_FIX: &str = "Give every lifecycle rule its own Id";

const S3_LIFECYCLE_RULES_PATH: &str = "Properties.LifecycleConfiguration.Rules";
const S3_CURRENT_TRANSITIONS: &str = "Transitions";
const S3_NONCURRENT_TRANSITIONS: &str = "NoncurrentVersionTransitions";

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum S3LifecycleDuplicateIdentity {
    Concrete(String),
    Expression(String),
}

#[derive(Clone)]
struct S3LifecycleDuplicateCandidate {
    container_scenario: usize,
    member_index: usize,
    effective_path: String,
    source_path: String,
    identity: S3LifecycleDuplicateIdentity,
    conditions: HashMap<String, bool>,
    condition_key: Vec<(String, bool)>,
}

fn s3_lifecycle_canonical_storage_class(storage_class: &str) -> String {
    match storage_class {
        "Glacier" => "GLACIER".to_string(),
        storage_class => storage_class.to_string(),
    }
}

fn s3_lifecycle_exact_value(value: &str) -> String {
    value.to_string()
}

fn s3_lifecycle_duplicate_identity(
    identity: &ScenarioStringIdentity,
    normalize: fn(&str) -> String,
) -> Option<S3LifecycleDuplicateIdentity> {
    match identity {
        ScenarioStringIdentity::Concrete(value) => {
            (!value.is_empty()).then(|| S3LifecycleDuplicateIdentity::Concrete(normalize(value)))
        }
        ScenarioStringIdentity::Expression(fingerprint) => {
            Some(S3LifecycleDuplicateIdentity::Expression(fingerprint.clone()))
        }
    }
}

fn s3_lifecycle_duplicate_candidates(
    model: &SemanticModel,
    resource_id: &str,
    list_path: &str,
    field_name: &str,
    base_conditions: &HashMap<String, bool>,
    normalize: fn(&str) -> String,
) -> Vec<S3LifecycleDuplicateCandidate> {
    let mut candidates = Vec::new();
    let mut seen = HashSet::new();
    for scenario in model.resolve_list_member_field_scenarios(resource_id, list_path, field_name, base_conditions) {
        let Some(identity) = s3_lifecycle_duplicate_identity(&scenario.identity, normalize) else {
            continue;
        };
        let condition_key = sorted_scenario_conditions(&scenario.conditions);
        if seen.insert((
            scenario.container_scenario,
            scenario.index,
            identity.clone(),
            condition_key.clone(),
            scenario.source_path.clone(),
        )) {
            candidates.push(S3LifecycleDuplicateCandidate {
                container_scenario: scenario.container_scenario,
                member_index: scenario.index,
                effective_path: scenario.effective_path,
                source_path: scenario.source_path,
                identity,
                conditions: scenario.conditions,
                condition_key,
            });
        }
    }
    candidates
}

fn s3_lifecycle_conditions_are_subset(subset: &HashMap<String, bool>, superset: &HashMap<String, bool>) -> bool {
    subset.iter().all(|(condition, value)| superset.get(condition) == Some(value))
}

fn push_s3_lifecycle_duplicate_diagnostics(
    diagnostics: &mut Vec<Diagnostic>,
    model: &SemanticModel,
    resource_id: &str,
    candidates: Vec<S3LifecycleDuplicateCandidate>,
    rule_id: &str,
    message: &str,
    suggested_fix: &str,
) {
    let mut groups: BTreeMap<(usize, S3LifecycleDuplicateIdentity), Vec<S3LifecycleDuplicateCandidate>> =
        BTreeMap::new();
    for candidate in candidates {
        groups.entry((candidate.container_scenario, candidate.identity.clone())).or_default().push(candidate);
    }

    let mut reported = BTreeSet::new();
    for group in groups.values_mut() {
        group.sort_unstable_by(|left, right| {
            left.member_index
                .cmp(&right.member_index)
                .then_with(|| left.condition_key.cmp(&right.condition_key))
                .then_with(|| left.source_path.cmp(&right.source_path))
        });
        let distinct_condition_count =
            group.iter().map(|candidate| &candidate.condition_key).collect::<BTreeSet<_>>().len();
        // Exact assignments and subset witnesses require no satisfiability
        // search. The fallback keeps one earliest representative per distinct
        // assignment, so its pair budget bounds the comparisons it performs.
        let mut earlier_candidates: Vec<S3LifecycleDuplicateCandidate> = Vec::new();
        let mut first_by_conditions: HashMap<Vec<(String, bool)>, usize> = HashMap::new();
        let mut condition_representatives: Vec<usize> = Vec::new();
        let mut cross_condition_search_allowed = None;

        for candidate in group.drain(..) {
            let condition_key = candidate.condition_key.clone();
            let exact_match = first_by_conditions
                .get(&condition_key)
                .and_then(|position| earlier_candidates.get(*position))
                .filter(|earlier| earlier.member_index < candidate.member_index);
            let subset_witness = condition_representatives
                .iter()
                .filter_map(|position| earlier_candidates.get(*position))
                .filter(|earlier| earlier.member_index < candidate.member_index)
                .find_map(|earlier| {
                    if s3_lifecycle_conditions_are_subset(&earlier.conditions, &candidate.conditions) {
                        Some(candidate.conditions.clone())
                    } else if s3_lifecycle_conditions_are_subset(&candidate.conditions, &earlier.conditions) {
                        Some(earlier.conditions.clone())
                    } else {
                        None
                    }
                });
            let witness = if exact_match.is_some() {
                Some(candidate.conditions.clone())
            } else if let Some(conditions) = subset_witness {
                Some(conditions)
            } else if condition_representatives.is_empty() {
                None
            } else {
                let search_allowed = *cross_condition_search_allowed.get_or_insert_with(|| {
                    distinct_condition_count <= 1
                        || model.duplicate_scenario_pair_comparisons_within_budget(distinct_condition_count)
                });
                if search_allowed {
                    condition_representatives
                        .iter()
                        .filter_map(|position| earlier_candidates.get(*position))
                        .filter(|earlier| earlier.member_index < candidate.member_index)
                        .find_map(|earlier| {
                            model.merge_provably_reachable_conditions(
                                resource_id,
                                &earlier.conditions,
                                &candidate.conditions,
                            )
                        })
                } else {
                    None
                }
            };

            if let Some(conditions) = witness {
                let report_key = (
                    candidate.effective_path.clone(),
                    candidate.source_path.clone(),
                    sorted_scenario_conditions(&conditions),
                );
                if reported.insert(report_key) {
                    let mut diagnostic = make_resource_diagnostic_at_source(
                        rule_id,
                        message,
                        model,
                        resource_id,
                        &candidate.effective_path,
                        &candidate.source_path,
                        Some(suggested_fix),
                    );
                    diagnostic.condition_scenario = (!conditions.is_empty()).then_some(conditions);
                    diagnostics.push(diagnostic);
                }
            }

            let position = earlier_candidates.len();
            if let std::collections::hash_map::Entry::Vacant(entry) = first_by_conditions.entry(condition_key) {
                entry.insert(position);
                condition_representatives.push(position);
            }
            earlier_candidates.push(candidate);
        }
    }
}

/// S3 moves objects down a fixed storage-class waterfall and never back up, so
/// a lifecycle rule must reach each class later than the classes above it.
fn s3_lifecycle_transition_rank(storage_class: &str) -> Option<u8> {
    match storage_class {
        "STANDARD_IA" => Some(1),
        "INTELLIGENT_TIERING" => Some(2),
        "ONEZONE_IA" => Some(3),
        "GLACIER_IR" => Some(4),
        "GLACIER" | "Glacier" => Some(5),
        "DEEP_ARCHIVE" => Some(6),
        _ => None,
    }
}

/// A later transition must land at least one day after the one before it when
/// the class it leaves has no minimum storage duration.
const S3_LIFECYCLE_TRANSITION_DEFAULT_GAP: i128 = 1;

/// Objects must stay in the class they leave for its minimum storage duration
/// before S3 moves them to another supported lower-cost class.
fn s3_lifecycle_transition_minimum_gap(from_class: &str, to_class: &str) -> Option<i128> {
    match (from_class, to_class) {
        (
            "STANDARD_IA",
            "INTELLIGENT_TIERING" | "ONEZONE_IA" | "GLACIER_IR" | "GLACIER" | "Glacier" | "DEEP_ARCHIVE",
        ) => Some(30),
        ("ONEZONE_IA", "GLACIER" | "Glacier" | "DEEP_ARCHIVE") => Some(30),
        ("GLACIER_IR", "GLACIER" | "Glacier" | "DEEP_ARCHIVE") => Some(90),
        ("GLACIER" | "Glacier", "DEEP_ARCHIVE") => Some(90),
        _ => None,
    }
}

struct S3LifecycleTransitionScenario {
    container_scenario: usize,
    storage_class: String,
    rank: u8,
    transition: serde_json::Value,
    transition_path: String,
    conditions: HashMap<String, bool>,
}

struct S3LifecycleDayTransition {
    container_scenario: usize,
    storage_class: String,
    rank: u8,
    days: i128,
    days_path: String,
    conditions: HashMap<String, bool>,
}

struct S3LifecycleDateTransition {
    container_scenario: usize,
    storage_class: String,
    rank: u8,
    date: String,
    date_path: String,
    conditions: HashMap<String, bool>,
}

fn s3_lifecycle_transition_date(value: &serde_json::Value) -> Option<String> {
    let timestamp = value.as_str()?;
    let date = timestamp.get(..10)?;
    let has_date_shape = date.bytes().enumerate().all(|(index, byte)| match index {
        4 | 7 => byte == b'-',
        _ => byte.is_ascii_digit(),
    });
    (has_date_shape && timestamp.as_bytes().get(10) == Some(&b'T')).then(|| date.to_string())
}

/// Concrete alternatives for each member of one transition list. Expanding
/// members independently prevents a conditional sibling from making every
/// other pair conditional or multiplying unrelated scenarios.
fn s3_lifecycle_transition_scenarios(
    model: &SemanticModel,
    resource_id: &str,
    rule_index: usize,
    rule_conditions: &HashMap<String, bool>,
    transitions_property: &str,
) -> Vec<S3LifecycleTransitionScenario> {
    let transitions_path = format!("{S3_LIFECYCLE_RULES_PATH}.{rule_index}.{transitions_property}");
    let mut transition_scenarios = Vec::new();
    for member in model.resolve_list_member_scenarios_shared(resource_id, &transitions_path).iter() {
        let Some(rule_and_member_conditions) =
            merge_reachable_scenario_conditions(model, resource_id, rule_conditions, &member.conditions)
        else {
            continue;
        };
        let transition_path = format!("{transitions_path}.{}", member.index);
        for (transition, value_conditions) in model.resolve_scenarios_json_shared(resource_id, &transition_path).iter()
        {
            let Some(conditions) =
                merge_reachable_scenario_conditions(model, resource_id, &rule_and_member_conditions, value_conditions)
            else {
                continue;
            };
            let storage_class_path = format!("{transition_path}.StorageClass");
            if model.scenario_uses_unresolved_parameter(resource_id, &storage_class_path, &conditions) {
                continue;
            }
            let Some(storage_class) = transition.get("StorageClass").and_then(serde_json::Value::as_str) else {
                continue;
            };
            let Some(rank) = s3_lifecycle_transition_rank(storage_class) else {
                continue;
            };
            transition_scenarios.push(S3LifecycleTransitionScenario {
                container_scenario: member.container_scenario,
                storage_class: storage_class.to_string(),
                rank,
                transition: transition.clone(),
                transition_path: transition_path.clone(),
                conditions,
            });
        }
    }
    transition_scenarios
}

/// Day-based transitions from concrete member scenarios. Parameter defaults
/// and allowed values are not deployment values, but an explicit caller
/// override is concrete and participates in the comparison.
fn s3_lifecycle_day_transitions(
    model: &SemanticModel,
    resource_id: &str,
    transition_scenarios: &[S3LifecycleTransitionScenario],
) -> Vec<S3LifecycleDayTransition> {
    let mut distinct_transitions = BTreeSet::new();
    transition_scenarios
        .iter()
        .filter_map(|scenario| {
            let days_path = format!("{}.TransitionInDays", scenario.transition_path);
            if model.scenario_uses_unresolved_parameter(resource_id, &days_path, &scenario.conditions) {
                return None;
            }
            let days = i128::from(scenario.transition.get("TransitionInDays").and_then(coerce_to_integer)?);
            Some(S3LifecycleDayTransition {
                container_scenario: scenario.container_scenario,
                storage_class: scenario.storage_class.clone(),
                rank: scenario.rank,
                days,
                days_path,
                conditions: scenario.conditions.clone(),
            })
        })
        // Scenarios that resolve to the same transition are one transition, so
        // they are compared, and counted against the pair budget, once.
        .filter(|transition| {
            distinct_transitions.insert((
                transition.container_scenario,
                transition.days_path.clone(),
                transition.storage_class.clone(),
                transition.days,
                sorted_scenario_conditions(&transition.conditions),
            ))
        })
        .collect()
}

fn s3_lifecycle_date_transitions(
    model: &SemanticModel,
    resource_id: &str,
    transition_scenarios: &[S3LifecycleTransitionScenario],
) -> Vec<S3LifecycleDateTransition> {
    let mut distinct_transitions = BTreeSet::new();
    transition_scenarios
        .iter()
        .filter_map(|scenario| {
            let date_path = format!("{}.TransitionDate", scenario.transition_path);
            if model.scenario_uses_unresolved_parameter(resource_id, &date_path, &scenario.conditions) {
                return None;
            }
            let date = scenario.transition.get("TransitionDate").and_then(s3_lifecycle_transition_date)?;
            Some(S3LifecycleDateTransition {
                container_scenario: scenario.container_scenario,
                storage_class: scenario.storage_class.clone(),
                rank: scenario.rank,
                date,
                date_path,
                conditions: scenario.conditions.clone(),
            })
        })
        .filter(|transition| {
            distinct_transitions.insert((
                transition.container_scenario,
                transition.date_path.clone(),
                transition.storage_class.clone(),
                transition.date.clone(),
                sorted_scenario_conditions(&transition.conditions),
            ))
        })
        .collect()
}

fn sorted_scenario_conditions(conditions: &HashMap<String, bool>) -> Vec<(String, bool)> {
    let mut sorted: Vec<(String, bool)> = conditions.iter().map(|(name, value)| (name.clone(), *value)).collect();
    sorted.sort_unstable();
    sorted
}

/// Transitions pair only within one alternative of one transition list: the
/// rule index, the rule list alternative, and the transition list alternative.
/// Each list alternative is compared, and budgeted, on its own.
type S3LifecycleTransitionListKey = (usize, usize, usize);

#[derive(Clone, Copy)]
struct S3LifecycleRuleActivity {
    order: bool,
    minimum_duration: bool,
}

fn s3_lifecycle_transitions_by_rank<T>(transitions: &[T], rank_of: impl Fn(&T) -> u8) -> BTreeMap<u8, Vec<&T>> {
    let mut transitions_by_rank = BTreeMap::new();
    for transition in transitions {
        transitions_by_rank.entry(rank_of(transition)).or_insert_with(Vec::new).push(transition);
    }
    transitions_by_rank
}

fn s3_lifecycle_cross_rank_pair_count<T>(transitions_by_rank: &BTreeMap<u8, Vec<&T>>) -> usize {
    let mut pair_count = 0usize;
    for (earlier_rank, earlier_transitions) in transitions_by_rank {
        for (later_rank, later_transitions) in transitions_by_rank {
            if later_rank > earlier_rank {
                pair_count =
                    pair_count.saturating_add(earlier_transitions.len().saturating_mul(later_transitions.len()));
            }
        }
    }
    pair_count
}

fn push_s3_lifecycle_day_transition_diagnostics(
    out: &mut Vec<Diagnostic>,
    m: &SemanticModel,
    name: &str,
    transitions_by_rank: &BTreeMap<u8, Vec<&S3LifecycleDayTransition>>,
    active_rules: S3LifecycleRuleActivity,
) {
    for (earlier_rank, earlier_transitions) in transitions_by_rank {
        for (later_rank, later_transitions) in transitions_by_rank {
            if later_rank <= earlier_rank {
                continue;
            }
            for earlier in earlier_transitions {
                for later in later_transitions {
                    let minimum_gap = s3_lifecycle_transition_minimum_gap(&earlier.storage_class, &later.storage_class);
                    let (rule_id, message) = if later.days <= earlier.days {
                        if !active_rules.order {
                            continue;
                        }
                        (
                            "E9016",
                            format!(
                                "Transition to {} at {} days must come after the transition to {} at {} days",
                                later.storage_class, later.days, earlier.storage_class, earlier.days
                            ),
                        )
                    } else {
                        if !active_rules.minimum_duration {
                            continue;
                        }
                        match minimum_gap {
                            Some(gap) if later.days - earlier.days < gap => (
                                "E9017",
                                format!(
                                    "Transition to {} at {} days must be at least {} days after the transition to {} at {} days",
                                    later.storage_class, later.days, gap, earlier.storage_class, earlier.days
                                ),
                            ),
                            _ => continue,
                        }
                    };
                    let Some(conditions) =
                        m.merge_provably_reachable_conditions(name, &earlier.conditions, &later.conditions)
                    else {
                        continue;
                    };
                    let earliest_valid_days = earlier.days + minimum_gap.unwrap_or(S3_LIFECYCLE_TRANSITION_DEFAULT_GAP);
                    let source_path = scenario_source_path_or_effective(m, name, &later.days_path, &conditions);
                    let mut diagnostic = make_resource_diagnostic_at_source(
                        rule_id,
                        &message,
                        m,
                        name,
                        &later.days_path,
                        &source_path,
                        Some(&format!(
                            "Set TransitionInDays for {} to at least {}",
                            later.storage_class, earliest_valid_days
                        )),
                    );
                    diagnostic.condition_scenario = (!conditions.is_empty()).then_some(conditions);
                    out.push(diagnostic);
                }
            }
        }
    }
}

fn push_s3_lifecycle_date_transition_diagnostics(
    out: &mut Vec<Diagnostic>,
    m: &SemanticModel,
    name: &str,
    transitions_by_rank: &BTreeMap<u8, Vec<&S3LifecycleDateTransition>>,
) {
    for (earlier_rank, earlier_transitions) in transitions_by_rank {
        for (later_rank, later_transitions) in transitions_by_rank {
            if later_rank <= earlier_rank {
                continue;
            }
            for earlier in earlier_transitions {
                for later in later_transitions {
                    if later.date > earlier.date {
                        continue;
                    }
                    let Some(conditions) =
                        m.merge_provably_reachable_conditions(name, &earlier.conditions, &later.conditions)
                    else {
                        continue;
                    };
                    let source_path = scenario_source_path_or_effective(m, name, &later.date_path, &conditions);
                    let mut diagnostic = make_resource_diagnostic_at_source(
                        "E9016",
                        &format!(
                            "Transition to {} on {} must come after the transition to {} on {}",
                            later.storage_class, later.date, earlier.storage_class, earlier.date
                        ),
                        m,
                        name,
                        &later.date_path,
                        &source_path,
                        Some(&format!("Set TransitionDate for {} after {}", later.storage_class, earlier.date)),
                    );
                    diagnostic.condition_scenario = (!conditions.is_empty()).then_some(conditions);
                    out.push(diagnostic);
                }
            }
        }
    }
}

/// A Storage Lens group matches objects strictly inside each
/// greater-than/less-than pair: (filter, greater-than bound, less-than bound).
const S3_STORAGE_LENS_GROUP_RANGES: [(&str, &str, &str); 2] =
    [("MatchObjectAge", "DaysGreaterThan", "DaysLessThan"), ("MatchObjectSize", "BytesGreaterThan", "BytesLessThan")];

fn s3_property_is_literal(m: &SemanticModel, name: &str, path: &str) -> bool {
    !m.is_from_parameter(name, path) && !m.is_from_intrinsic(name, path)
}

#[derive(Clone, Copy)]
enum S3ReplicationDestinationReference {
    Arn,
    BucketName,
}

#[derive(Clone, Copy)]
enum S3ReplicationDestinationIntrinsic {
    Sub,
    Join,
}

/// The placeholder name when `value` is exactly one `<prefix>name}` placeholder;
/// an escaped `${!name}` is literal text, not a placeholder.
fn s3_replication_exact_placeholder<'a>(value: &'a str, prefix: &str) -> Option<&'a str> {
    let name = value.strip_prefix(prefix)?.strip_suffix('}')?;
    (!name.is_empty() && !name.starts_with('!') && !name.contains('{') && !name.contains('}')).then_some(name)
}

/// The bucket-name component of `arn:<partition>:s3:::<bucket name>`, where the
/// partition is exactly one non-empty, colon-free segment.
fn s3_arn_bucket_component(rendered: &str) -> Option<&str> {
    let (partition, bucket_component) = rendered.strip_prefix("arn:")?.split_once(":s3:::")?;
    (!partition.is_empty() && !partition.contains(':')).then_some(bucket_component)
}

/// The single resource placeholder a partially rendered `Fn::Sub` or `Fn::Join`
/// destination keeps: the whole ARN, or the bucket name inside an S3 ARN.
struct S3ReplicationDestinationPlaceholder<'a> {
    intrinsic: S3ReplicationDestinationIntrinsic,
    reference: S3ReplicationDestinationReference,
    name: &'a str,
}

fn s3_replication_destination_placeholder(reason: &str) -> Option<S3ReplicationDestinationPlaceholder<'_>> {
    let (intrinsic, rendered, placeholder_prefix) = if let Some(rendered) = reason.strip_prefix(SUB_PARTIAL_PREFIX) {
        (S3ReplicationDestinationIntrinsic::Sub, rendered, "${")
    } else if let Some(rendered) = reason.strip_prefix(JOIN_PARTIAL_PREFIX) {
        (S3ReplicationDestinationIntrinsic::Join, rendered, UNRESOLVED_REF_PLACEHOLDER_PREFIX)
    } else {
        return None;
    };

    if let Some(name) = s3_replication_exact_placeholder(rendered, placeholder_prefix) {
        return Some(S3ReplicationDestinationPlaceholder {
            intrinsic,
            reference: S3ReplicationDestinationReference::Arn,
            name,
        });
    }
    let name = s3_replication_exact_placeholder(s3_arn_bucket_component(rendered)?, placeholder_prefix)?;
    Some(S3ReplicationDestinationPlaceholder {
        intrinsic,
        reference: S3ReplicationDestinationReference::BucketName,
        name,
    })
}

/// Whether the resolver rendered `placeholder` for a `kind` edge to `target`: a
/// Sub writes `${Bucket.Arn}` or `${Bucket}`, a Join writes `{ref:Bucket}` for both.
fn s3_replication_placeholder_names_edge(
    placeholder: &S3ReplicationDestinationPlaceholder<'_>,
    target: &str,
    kind: &RefKind,
) -> bool {
    match (placeholder.reference, kind) {
        (S3ReplicationDestinationReference::Arn, RefKind::GetAtt { attr }) if attr == "Arn" => {
            match placeholder.intrinsic {
                S3ReplicationDestinationIntrinsic::Sub => placeholder.name.strip_suffix(".Arn") == Some(target),
                S3ReplicationDestinationIntrinsic::Join => placeholder.name == target,
            }
        }
        (S3ReplicationDestinationReference::BucketName, RefKind::Ref) => placeholder.name == target,
        _ => false,
    }
}

/// The template bucket that is provably the complete destination represented by
/// an `Fn::Sub` or `Fn::Join` expression.
fn s3_replication_destination_in_arn<'a>(
    model: &'a SemanticModel,
    resource_id: &str,
    bucket_path: &str,
    bucket: &serde_json::Value,
) -> Option<&'a str> {
    let reason = bucket.get(MARKER_DYNAMIC)?.as_str()?;
    let placeholder = s3_replication_destination_placeholder(reason)?;
    // A variable map resolves its values at the Sub's own path and can bind the
    // placeholder to a value merely derived from the bucket whose name it shadows,
    // so only the string form proves that an edge here belongs to its placeholder.
    // shortcut: a map whose key maps to its own bucket is skipped as well; expand
    // when authored map entries can be compared structurally.
    let is_string_form_sub = model.authored_sub_has_variable_map(resource_id, bucket_path) == Some(false);
    if matches!(placeholder.intrinsic, S3ReplicationDestinationIntrinsic::Sub) && !is_string_form_sub {
        return None;
    }
    let join_item_prefix = format!("{}.{}.1.", bucket_path, FN_JOIN);
    model.graph.outgoing(resource_id).into_iter().find_map(|edge| {
        if edge.condition_context.is_some() || !model.resources.contains_key(&edge.target) {
            return None;
        }
        let has_direct_source_path = match placeholder.intrinsic {
            S3ReplicationDestinationIntrinsic::Sub => edge.source_path == bucket_path,
            S3ReplicationDestinationIntrinsic::Join => edge
                .source_path
                .strip_prefix(&join_item_prefix)
                .is_some_and(|index| !index.is_empty() && index.bytes().all(|byte| byte.is_ascii_digit())),
        };
        (has_direct_source_path && s3_replication_placeholder_names_edge(&placeholder, &edge.target, &edge.kind))
            .then_some(edge.target.as_str())
    })
}

/// Why a bucket in the same template cannot be a replication destination, or
/// `None` when its versioning is enabled or only known at deployment (its
/// Properties are built by an intrinsic, or its status is not a literal).
fn s3_bucket_versioning_not_enabled(properties: &serde_json::Value) -> Option<String> {
    let properties = properties.as_object()?;
    if properties.keys().any(|key| key.starts_with("Fn::")) {
        return None;
    }
    let Some(versioning) = properties.get("VersioningConfiguration") else {
        return Some("has no VersioningConfiguration".to_string());
    };
    let status = versioning.get("Status")?.as_str()?;
    (status != "Enabled").then(|| format!("has versioning status {}", status))
}

/// Protocols whose FromPort/ToPort must be present: TCP and UDP take a port
/// range and ICMP takes a type/code pair. ICMPv6 is deliberately absent - its
/// type/code are optional, and omitting them allows every type and code.
const SG_PORT_REQUIRED_PROTOCOL_NAMES: [&str; 9] = ["1", "icmp", "6", "tcp", "17", "udp", "TCP", "UDP", "ICMP"];
const SG_PORT_REQUIRED_PROTOCOL_NUMBERS: [i64; 3] = [1, 6, 17];

/// Protocols for which FromPort/ToPort carry meaning: a port range for
/// TCP/UDP, an ICMP type/code for ICMP and ICMPv6. Any other protocol -
/// including the all-protocols wildcard -1 - allows traffic on every port
/// regardless of the range given, so the ports are ignored.
const SG_PORT_MEANINGFUL_PROTOCOL_NAMES: [&str; 13] =
    ["1", "icmp", "6", "tcp", "17", "udp", "TCP", "UDP", "ICMP", "58", "icmpv6", "ICMPv6", "ICMPV6"];
const SG_PORT_MEANINGFUL_PROTOCOL_NUMBERS: [i64; 4] = [1, 6, 17, 58];

/// `None` when the protocol is not a resolved scalar (absent, still a
/// reference, or a non-integral number), so callers can neither require nor
/// flag ports for a value they cannot classify.
fn sg_protocol_is_listed(protocol: &serde_json::Value, names: &[&str], numbers: &[i64]) -> Option<bool> {
    match protocol {
        serde_json::Value::String(name) => Some(names.contains(&name.as_str())),
        serde_json::Value::Number(number) => number.as_i64().map(|value| numbers.contains(&value)),
        _ => None,
    }
}

fn sg_protocol_requires_ports(protocol: Option<&serde_json::Value>) -> bool {
    protocol
        .and_then(|value| {
            sg_protocol_is_listed(value, &SG_PORT_REQUIRED_PROTOCOL_NAMES, &SG_PORT_REQUIRED_PROTOCOL_NUMBERS)
        })
        .unwrap_or(false)
}

fn sg_protocol_ignores_ports(protocol: Option<&serde_json::Value>) -> bool {
    protocol
        .and_then(|value| {
            sg_protocol_is_listed(value, &SG_PORT_MEANINGFUL_PROTOCOL_NAMES, &SG_PORT_MEANINGFUL_PROTOCOL_NUMBERS)
        })
        .map(|is_meaningful| !is_meaningful)
        .unwrap_or(false)
}

const GUARDDUTY_DETECTOR_TYPE: &str = "AWS::GuardDuty::Detector";
const GUARDDUTY_DATA_SOURCES_PROPERTY: &str = "DataSources";
const GUARDDUTY_FEATURES_PROPERTY: &str = "Features";
const ACM_CERTIFICATE_TYPE: &str = "AWS::CertificateManager::Certificate";
const DOMAIN_VALIDATION_OPTIONS_PATH: &str = "Properties.DomainValidationOptions";
const LAMBDA_ENVIRONMENT_VARIABLES_PATH: &str = "Properties.Environment.Variables";
const LAMBDA_ENVIRONMENT_MAX_BYTES: usize = 4096;
const LAMBDA_LAYERS_PATH: &str = "Properties.Layers";
/// The longest layer version ARN Lambda accepts is this many characters plus the
/// length of its partition and Region.
const LAMBDA_LAYER_ARN_BASE_LENGTH: usize = 176;
const LAMBDA_LAYER_ARN_LONGEST_KNOWN_REGION_LIMIT: usize = 200;
const LAMBDA_FUNCTION_TYPE: &str = "AWS::Lambda::Function";
const LAMBDA_CODE_ZIP_FILE_PATH: &str = "Properties.Code.ZipFile";
const LAMBDA_RUNTIME_PROPERTY: &str = "Runtime";
const LAMBDA_EVENT_SOURCE_MAPPING_TYPE: &str = "AWS::Lambda::EventSourceMapping";
const EVENT_SOURCE_ARN_PATH: &str = "Properties.EventSourceArn";
const STARTING_POSITION_PROPERTY: &str = "StartingPosition";
const STARTING_POSITION_PATH: &str = "Properties.StartingPosition";
/// Event sources read as a stream, where Lambda needs a position to start from.
const STREAM_EVENT_SOURCE_SERVICES: [&str; 3] = ["dynamodb", "kafka", "kinesis"];
const SQS_SERVICE: &str = "sqs";
const DYNAMODB_TABLE_TYPE: &str = "AWS::DynamoDB::Table";
const DYNAMODB_BILLING_MODE_PATH: &str = "Properties.BillingMode";
const DYNAMODB_PAY_PER_REQUEST: &str = "PAY_PER_REQUEST";
const DYNAMODB_PROVISIONED_THROUGHPUT_PATH: &str = "Properties.ProvisionedThroughput";
const DYNAMODB_CAPACITY_PROPERTIES: [&str; 2] = ["ReadCapacityUnits", "WriteCapacityUnits"];
const DYNAMODB_KEY_SCHEMA_PATH: &str = "Properties.KeySchema";
const DYNAMODB_KEY_TYPE_ORDER: [&str; 2] = ["HASH", "RANGE"];
const ELASTICACHE_REPLICATION_GROUP_TYPE: &str = "AWS::ElastiCache::ReplicationGroup";
const ELASTICACHE_ENGINE_PATH: &str = "Properties.Engine";
const TRANSIT_ENCRYPTION_ENABLED_PROPERTY: &str = "TransitEncryptionEnabled";
const TRANSIT_ENCRYPTION_ENABLED_PATH: &str = "Properties.TransitEncryptionEnabled";
const RDS_DB_INSTANCE_TYPE: &str = "AWS::RDS::DBInstance";
const RDS_DB_CLUSTER_TYPE: &str = "AWS::RDS::DBCluster";
const STORAGE_ENCRYPTED_PROPERTY: &str = "StorageEncrypted";
const STORAGE_ENCRYPTED_PATH: &str = "Properties.StorageEncrypted";
const DB_INSTANCE_ENGINE_PATH: &str = "Properties.Engine";
const DB_INSTANCE_BACKUP_RETENTION_PERIOD_PATH: &str = "Properties.BackupRetentionPeriod";
const AURORA_ENGINE_PREFIX: &str = "aurora";
const DB_INSTANCE_BACKUP_RETENTION_MAXIMUM_DAYS: i64 = 35;
/// A DB instance that belongs to a cluster or replicates another instance takes
/// its backup retention from that source and ignores its own value, so only a
/// standalone instance is held to the maximum.
const DB_INSTANCE_BACKUP_RETENTION_SOURCE_PROPERTIES: [&str; 2] = ["DBClusterIdentifier", "SourceDBInstanceIdentifier"];
const CLOUDWATCH_ALARM_TYPE: &str = "AWS::CloudWatch::Alarm";
const CLOUDWATCH_ALARM_PERIOD_PATH: &str = "Properties.Period";
/// The alarm periods CloudWatch accepts below one minute; every longer period
/// must be a whole number of minutes.
const CLOUDWATCH_ALARM_SUB_MINUTE_PERIODS: [i64; 3] = [10, 20, 30];
const CLOUDWATCH_ALARM_MINUTE_SECONDS: i64 = 60;
/// The DB cluster owns these settings for every Aurora instance it contains:
/// RDS rejects storage and master password on a cluster member, and the other
/// values are documented as having no effect at the instance level.
const AURORA_INSTANCE_CLUSTER_MANAGED_PROPERTIES: [&str; 5] = [
    "AllocatedStorage",
    "CopyTagsToSnapshot",
    "DeletionProtection",
    "EnableIAMDatabaseAuthentication",
    "MasterUserPassword",
];
const DB_CLUSTER_ENGINE_PATH: &str = "Properties.Engine";
const DB_CLUSTER_ENGINE_MODE_PROPERTY: &str = "EngineMode";
const DB_CLUSTER_ENGINE_MODE_PATH: &str = "Properties.EngineMode";
const DB_CLUSTER_PROVISIONED_ENGINE_MODE: &str = "provisioned";
const DB_CLUSTER_SERVERLESS_ENGINE_MODE: &str = "serverless";
const DB_CLUSTER_SERVERLESS_V1_SCALING_PROPERTY: &str = "ScalingConfiguration";
const DB_CLUSTER_SERVERLESS_V2_SCALING_PROPERTY: &str = "ServerlessV2ScalingConfiguration";
const AURORA_CLUSTER_ENGINES: [&str; 2] = ["aurora-mysql", "aurora-postgresql"];
const MULTI_AZ_CLUSTER_ENGINES: [&str; 2] = ["mysql", "postgres"];
/// Aurora clusters grow their cluster volume on demand, so the per-instance
/// storage, class and network settings of a Multi-AZ DB cluster do not apply.
const AURORA_CLUSTER_MULTI_AZ_ONLY_PROPERTIES: [&str; 4] =
    ["AllocatedStorage", "DBClusterInstanceClass", "Iops", "PubliclyAccessible"];
const AURORA_CLUSTER_STORAGE_TYPES: [&str; 2] = ["aurora", "aurora-iopt1"];
const MULTI_AZ_CLUSTER_AURORA_ONLY_PROPERTIES: [&str; 13] = [
    "AvailabilityZones",
    "BacktrackWindow",
    "Domain",
    "DomainIAMRoleName",
    "EnableGlobalWriteForwarding",
    "EnableHttpEndpoint",
    "EnableIAMDatabaseAuthentication",
    "EngineMode",
    "GlobalClusterIdentifier",
    "NetworkType",
    "ScalingConfiguration",
    "ServerlessV2ScalingConfiguration",
    "SourceRegion",
];
const MULTI_AZ_CLUSTER_STORAGE_TYPES: [&str; 3] = ["io1", "io2", "gp3"];
/// Multi-AZ DB clusters default to io1 storage when `StorageType` is omitted,
/// and every provisioned-IOPS storage type needs an explicit `Iops`.
const MULTI_AZ_CLUSTER_PROVISIONED_IOPS_STORAGE_TYPES: [&str; 2] = ["io1", "io2"];
const DB_CLUSTER_STORAGE_TYPE_PROPERTY: &str = "StorageType";
const DB_CLUSTER_STORAGE_TYPE_PATH: &str = "Properties.StorageType";
const DB_CLUSTER_IOPS_PROPERTY: &str = "Iops";
const DB_CLUSTER_ALLOCATED_STORAGE_PROPERTY: &str = "AllocatedStorage";
const DB_CLUSTER_INSTANCE_CLASS_PROPERTY: &str = "DBClusterInstanceClass";
const DB_CLUSTER_REPLICATION_SOURCE_PROPERTY: &str = "ReplicationSourceIdentifier";
const TARGET_GROUP_TARGET_TYPE_PATH: &str = "Properties.TargetType";
const LAMBDA_TARGET_TYPE: &str = "lambda";
/// A Lambda target group has no network address of its own, so the listener
/// settings that describe one are rejected for it and required for every other
/// target type.
const TARGET_GROUP_NETWORK_PROPERTIES: [&str; 3] = ["Port", "Protocol", "VpcId"];
const LAMBDA_TARGET_GROUP_REJECTED_PROPERTIES: [&str; 6] =
    ["HealthCheckPort", "HealthCheckProtocol", "Port", "Protocol", "ProtocolVersion", "VpcId"];
const TARGET_GROUP_HEALTH_CHECK_PROTOCOL_PATH: &str = "Properties.HealthCheckProtocol";
const HTTP_HEALTH_CHECK_PROTOCOLS: [&str; 2] = ["HTTP", "HTTPS"];
const TARGET_GROUP_MATCHER_PROPERTY: &str = "Matcher";
const TARGET_GROUP_MATCHER_PATH: &str = "Properties.Matcher";
const TARGET_GROUP_PROTOCOL_VERSION_PROPERTY: &str = "ProtocolVersion";
const TARGET_GROUP_PROTOCOL_VERSION_PATH: &str = "Properties.ProtocolVersion";
const CONTAINER_DEFINITIONS_PROPERTY: &str = "ContainerDefinitions";
const CONTAINER_LOG_CONFIGURATION_PROPERTY: &str = "LogConfiguration";
const LOG_DRIVER_PROPERTY: &str = "LogDriver";
const LOG_OPTIONS_PROPERTY: &str = "Options";
const AWSLOGS_LOG_DRIVER: &str = "awslogs";
const AWSLOGS_REQUIRED_OPTIONS: [&str; 2] = ["awslogs-group", "awslogs-region"];
const EC2_INSTANCE_TYPE: &str = "AWS::EC2::Instance";
const EC2_NETWORK_INTERFACE_TYPE: &str = "AWS::EC2::NetworkInterface";
const PRIVATE_IP_ADDRESS_PROPERTY: &str = "PrivateIpAddress";
const PRIVATE_IP_ADDRESSES_PROPERTY: &str = "PrivateIpAddresses";
const NETWORK_INTERFACES_PROPERTY: &str = "NetworkInterfaces";
const PRIMARY_PRIVATE_IP_PROPERTY: &str = "Primary";
const SECURITY_GROUP_RULE_DIRECTIONS: [&str; 2] = ["SecurityGroupIngress", "SecurityGroupEgress"];
const SECURITY_GROUP_RULE_TYPES: [&str; 2] = ["AWS::EC2::SecurityGroupIngress", "AWS::EC2::SecurityGroupEgress"];
const IP_PROTOCOL_PROPERTY: &str = "IpProtocol";
const FROM_PORT_PROPERTY: &str = "FromPort";
const TO_PORT_PROPERTY: &str = "ToPort";
/// The port value that stands for every port of a TCP or UDP rule and, in the
/// ICMP position, for every type or code.
const ALL_PORTS: i64 = -1;
const ALL_PROTOCOLS: &str = "-1";
const ICMP_PROTOCOLS: [&str; 4] = ["icmp", "1", "icmpv6", "58"];
/// A DB cluster created from one of these sources takes its storage encryption
/// from the source, so its own `StorageEncrypted` value does not settle whether it
/// is encrypted.
const DB_CLUSTER_ENCRYPTION_SOURCE_PROPERTIES: [&str; 5] = [
    "GlobalClusterIdentifier",
    "ReplicationSourceIdentifier",
    "SnapshotIdentifier",
    "SourceDBClusterIdentifier",
    "SourceDbClusterResourceId",
];
const LISTENER_RULE_TYPE: &str = "AWS::ElasticLoadBalancingV2::ListenerRule";
const TARGET_GROUP_TYPE: &str = "AWS::ElasticLoadBalancingV2::TargetGroup";
const TARGET_GROUP_PROTOCOL_PATH: &str = "Properties.Protocol";
const GENEVE_PROTOCOL: &str = "GENEVE";
const SCALING_POLICY_TYPE: &str = "AWS::AutoScaling::ScalingPolicy";
const SCALING_POLICY_TYPE_PATH: &str = "Properties.PolicyType";
const AUTO_SCALING_GROUP_TYPE: &str = "AWS::AutoScaling::AutoScalingGroup";
const AUTO_SCALING_GROUP_MIN_SIZE_PATH: &str = "Properties.MinSize";
const AUTO_SCALING_GROUP_MAX_SIZE_PATH: &str = "Properties.MaxSize";
const TARGET_TRACKING_SCALING_POLICY: &str = "TargetTrackingScaling";
const ECS_SERVICE_TYPE: &str = "AWS::ECS::Service";
const ECS_SERVICE_LAUNCH_TYPE_PATH: &str = "Properties.LaunchType";
const ECS_SERVICE_LAUNCH_TYPE_PROPERTY: &str = "LaunchType";
const ECS_SERVICE_CAPACITY_PROVIDER_STRATEGY_PATH: &str = "Properties.CapacityProviderStrategy";
const ECS_SERVICE_CAPACITY_PROVIDER_STRATEGY_PROPERTY: &str = "CapacityProviderStrategy";
const ECS_SERVICE_CLUSTER_PATH: &str = "Properties.Cluster";
const ECS_CLUSTER_TYPE: &str = "AWS::ECS::Cluster";
const ECS_CLUSTER_CAPACITY_PROVIDER_ASSOCIATIONS_TYPE: &str = "AWS::ECS::ClusterCapacityProviderAssociations";
const ECS_CLUSTER_CAPACITY_PROVIDER_ASSOCIATIONS_CLUSTER_PATH: &str = "Properties.Cluster";
const ECS_DEFAULT_CAPACITY_PROVIDER_STRATEGY_PATH: &str = "Properties.DefaultCapacityProviderStrategy";
const ECS_DEFAULT_CAPACITY_PROVIDER_STRATEGY_PROPERTY: &str = "DefaultCapacityProviderStrategy";
const ECS_TASK_DEFINITION_TYPE: &str = "AWS::ECS::TaskDefinition";
const FARGATE_LAUNCH_TYPE: &str = "FARGATE";
/// The capacity providers ECS manages itself; a strategy that names one runs the
/// service's tasks on Fargate.
const FARGATE_CAPACITY_PROVIDERS: [&str; 2] = ["FARGATE", "FARGATE_SPOT"];
const EC2_LAUNCH_TEMPLATE_TYPE: &str = "AWS::EC2::LaunchTemplate";
/// The block device mapping owners whose Iops rules CloudFormation enforces at
/// stack creation; launch templates and spot fleets defer them to launch time.
const EBS_IOPS_ERROR_RESOURCE_TYPES: [&str; 2] = ["AWS::EC2::Instance", "AWS::AutoScaling::LaunchConfiguration"];
const LAUNCH_TEMPLATE_SECURITY_GROUP_IDS_PATH: &str = "Properties.LaunchTemplateData.SecurityGroupIds";
const LAUNCH_TEMPLATE_NETWORK_INTERFACES_PATH: &str = "Properties.LaunchTemplateData.NetworkInterfaces";
const EC2_SECURITY_GROUP_TYPE: &str = "AWS::EC2::SecurityGroup";
const EC2_SUBNET_TYPE: &str = "AWS::EC2::Subnet";
const EC2_VPC_TYPE: &str = "AWS::EC2::VPC";
const VPC_ID_PATH: &str = "Properties.VpcId";

/// A value authored literally in one or more deployments of a resource, with the
/// condition assignment that selects it. The assignment is empty when every
/// deployment shares the value.
struct LiteralScenario<T> {
    value: T,
    conditions: HashMap<String, bool>,
}

/// The value authored at `path` in each provably reachable deployment of the
/// resource, converted with `convert`. A deployment whose value is supplied by a
/// parameter or intrinsic function is left out, because that value is unknown
/// before deployment, as is one whose value `convert` rejects.
fn literal_scenarios_with<T>(
    m: &SemanticModel,
    resource_id: &str,
    path: &str,
    convert: impl Fn(&serde_json::Value) -> Option<T>,
) -> Vec<LiteralScenario<T>> {
    m.resolve_scenarios_json_shared(resource_id, path)
        .iter()
        .filter_map(|(value, conditions)| {
            let conditions = m.merge_provably_reachable_conditions(resource_id, conditions, &HashMap::new())?;
            if !is_authored_literal(m, resource_id, path, &conditions) {
                return None;
            }
            Some(LiteralScenario { value: convert(value)?, conditions })
        })
        .collect()
}

fn literal_string_scenarios(m: &SemanticModel, resource_id: &str, path: &str) -> Vec<LiteralScenario<String>> {
    literal_scenarios_with(m, resource_id, path, |value| value.as_str().map(String::from))
}

/// A finding on the deployment identified by `conditions`, anchored at the
/// authored branch of `effective_path` that deployment selects.
fn make_scenario_diagnostic(
    rule_id: &str,
    message: &str,
    m: &SemanticModel,
    resource_id: &str,
    effective_path: &str,
    conditions: HashMap<String, bool>,
    suggested_fix: Option<&str>,
) -> Diagnostic {
    let source_path = scenario_source_path_or_effective(m, resource_id, effective_path, &conditions);
    let mut diagnostic = make_resource_diagnostic_at_source(
        rule_id,
        message,
        m,
        resource_id,
        effective_path,
        &source_path,
        suggested_fix,
    );
    diagnostic.condition_scenario = (!conditions.is_empty()).then_some(conditions);
    diagnostic
}

/// The resource of `resource_type` that the property at `path` references with a
/// `Ref` or `Fn::GetAtt` in each provably reachable deployment of the resource.
fn referenced_resource_scenarios<'a>(
    m: &'a SemanticModel,
    resource_id: &str,
    path: &str,
    resource_type: &str,
) -> Vec<LiteralScenario<&'a str>> {
    m.resolve_scenarios_shared(resource_id, path)
        .iter()
        .filter_map(|(resolved, conditions)| {
            let ResolvedValue::Reference { target, .. } = resolved else {
                return None;
            };
            let (target, resource) = m.resources.get_key_value(target)?;
            if resource.resource_type != resource_type {
                return None;
            }
            let conditions = m.merge_provably_reachable_conditions(resource_id, conditions, &HashMap::new())?;
            Some(LiteralScenario { value: target.as_str(), conditions })
        })
        .collect()
}

/// One item of a list-valued property, addressed by its effective index path, in
/// the deployments that select the list containing it.
struct ListItemScenario {
    item_path: String,
    conditions: HashMap<String, bool>,
}

/// The items of the list at `list_path` in each provably reachable deployment
/// that authors it as a list. A whole list selected by `Fn::If` contributes its
/// branches' items under each branch's conditions, so an item index that only
/// one branch reaches carries that branch's conditions; a branch that omits the
/// property or supplies the list from a parameter or intrinsic function has no
/// items known before deployment and contributes none. Conditions nested inside
/// an item are left to the per-item resolution, so a literal list yields exactly
/// one scenario per item.
fn list_item_scenarios(m: &SemanticModel, resource_id: &str, list_path: &str) -> Vec<ListItemScenario> {
    m.resolve_outer_scenarios(resource_id, list_path)
        .into_iter()
        .filter_map(|(list, branch_conditions)| {
            let item_count = match &list {
                ResolvedValue::Concrete { value } => value.as_array()?.len(),
                ResolvedValue::List { items } => items.len(),
                _ => return None,
            };
            let conditions = m.merge_provably_reachable_conditions(resource_id, &branch_conditions, &HashMap::new())?;
            Some((item_count, conditions))
        })
        .flat_map(|(item_count, conditions)| {
            (0..item_count).map(move |item_index| ListItemScenario {
                item_path: format!("{list_path}.{item_index}"),
                conditions: conditions.clone(),
            })
        })
        .collect()
}

/// GuardDuty rejects a detector that configures both the legacy `DataSources` and
/// the `Features` that replace them, so any provably reachable deployment that
/// sets both fails. Each such deployment is reported once, at the authored
/// properties it uses, with the condition values that select it.
fn guardduty_detector_configuration_diagnostics(m: &SemanticModel) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    for detector_id in m.resources_of_type(GUARDDUTY_DETECTOR_TYPE) {
        let mut reported_scenarios = BTreeSet::new();
        let configuration_scenarios = m.resolve_properties_scenarios_projected(
            detector_id,
            &[GUARDDUTY_DATA_SOURCES_PROPERTY, GUARDDUTY_FEATURES_PROPERTY],
        );
        for (properties, branch_conditions) in configuration_scenarios.iter() {
            if !scenario_has_effective_property(properties, GUARDDUTY_DATA_SOURCES_PROPERTY)
                || !scenario_has_effective_property(properties, GUARDDUTY_FEATURES_PROPERTY)
            {
                continue;
            }
            let Some(conditions) =
                m.merge_provably_reachable_conditions(detector_id, branch_conditions, &HashMap::new())
            else {
                continue;
            };
            if !reported_scenarios.insert(sorted_scenario_conditions(&conditions)) {
                continue;
            }
            diagnostics.push(make_scenario_diagnostic(
                "E3063",
                "'DataSources' and 'Features' cannot both be specified",
                m,
                detector_id,
                KEY_PROPERTIES,
                conditions,
                Some("Remove 'DataSources' and configure the detector with 'Features'"),
            ));
        }
    }
    diagnostics
}

/// Domain names compare case-insensitively, so a parent domain written in a
/// different case still contains the name.
fn is_domain_or_subdomain(domain_name: &str, parent_domain: &str) -> bool {
    let domain_name = domain_name.to_lowercase();
    let parent_domain = parent_domain.to_lowercase();
    domain_name == parent_domain || domain_name.ends_with(&format!(".{parent_domain}"))
}

/// ACM sends validation email to addresses at the `ValidationDomain`, which must
/// be the `DomainName` it validates or one of that name's parent domains.
fn certificate_validation_domain_diagnostics(m: &SemanticModel) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    for certificate_id in m.resources_of_type(ACM_CERTIFICATE_TYPE) {
        for option in list_item_scenarios(m, certificate_id, DOMAIN_VALIDATION_OPTIONS_PATH) {
            let domain_name_path = format!("{}.DomainName", option.item_path);
            let validation_domains =
                literal_string_scenarios(m, certificate_id, &format!("{}.ValidationDomain", option.item_path));
            for domain_name in literal_string_scenarios(m, certificate_id, &domain_name_path) {
                for validation_domain in &validation_domains {
                    if is_domain_or_subdomain(&domain_name.value, &validation_domain.value) {
                        continue;
                    }
                    let Some(option_and_domain_conditions) = m.merge_provably_reachable_conditions(
                        certificate_id,
                        &option.conditions,
                        &domain_name.conditions,
                    ) else {
                        continue;
                    };
                    let Some(conditions) = m.merge_provably_reachable_conditions(
                        certificate_id,
                        &option_and_domain_conditions,
                        &validation_domain.conditions,
                    ) else {
                        continue;
                    };
                    diagnostics.push(make_scenario_diagnostic(
                        "E3503",
                        &format!(
                            "ValidationDomain '{}' must be DomainName '{}' or a superdomain of it",
                            validation_domain.value, domain_name.value
                        ),
                        m,
                        certificate_id,
                        &domain_name_path,
                        conditions,
                        Some("Set ValidationDomain to the DomainName or one of its parent domains"),
                    ));
                }
            }
        }
    }
    diagnostics
}

/// The variables of one authored alternative of the environment whose values are
/// literal strings. A value selected by a nested condition or supplied by a
/// parameter or intrinsic function is unknown before deployment and is left out,
/// so the encoding measured from these variables is never larger than the
/// deployed one.
fn literal_environment_variables(
    m: &SemanticModel,
    function_id: &str,
    variables: &ResolvedValue,
    conditions: &HashMap<String, bool>,
) -> Option<serde_json::Map<String, serde_json::Value>> {
    let authored_strings: Vec<(String, String)> = match variables {
        ResolvedValue::Map { entries } => entries
            .iter()
            .filter_map(|entry| match &entry.value {
                ResolvedValue::Concrete { value } => Some((entry.key.clone(), value.as_str()?.to_string())),
                _ => None,
            })
            .collect(),
        ResolvedValue::Concrete { value } => value
            .as_object()?
            .iter()
            .filter_map(|(name, value)| Some((name.clone(), value.as_str()?.to_string())))
            .collect(),
        _ => return None,
    };
    Some(
        authored_strings
            .into_iter()
            .filter_map(|(name, value)| {
                let value_path = scenario_source_path_or_effective(
                    m,
                    function_id,
                    &format!("{LAMBDA_ENVIRONMENT_VARIABLES_PATH}.{name}"),
                    conditions,
                );
                (!m.is_from_intrinsic(function_id, &value_path) && !m.is_from_parameter(function_id, &value_path))
                    .then_some((name, serde_json::Value::String(value)))
            })
            .collect(),
    )
}

/// Lambda limits the environment variables to 4 KB measured as the UTF-8 bytes
/// of their compact JSON encoding, so quotes, colons, commas, and braces count
/// toward the limit along with the names and values. Each authored alternative
/// of the variable map is measured for the reachable deployments that select it.
fn lambda_environment_size_diagnostics(m: &SemanticModel) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    for resource_type in LAMBDA_FUNCTION_RESOURCE_TYPES {
        for function_id in m.resources_of_type(resource_type) {
            for (variables, conditions) in m.resolve_outer_scenarios(function_id, LAMBDA_ENVIRONMENT_VARIABLES_PATH) {
                let Some(conditions) = m.merge_provably_reachable_conditions(function_id, &conditions, &HashMap::new())
                else {
                    continue;
                };
                let Some(literal_variables) = literal_environment_variables(m, function_id, &variables, &conditions)
                else {
                    continue;
                };
                let encoded_size = serde_json::Value::Object(literal_variables).to_string().len();
                if encoded_size <= LAMBDA_ENVIRONMENT_MAX_BYTES {
                    continue;
                }
                diagnostics.push(make_scenario_diagnostic(
                    "E3697",
                    &format!(
                        "Environment variables total {encoded_size} bytes, which exceeds the 4 KB \
                         ({LAMBDA_ENVIRONMENT_MAX_BYTES} bytes) limit"
                    ),
                    m,
                    function_id,
                    LAMBDA_ENVIRONMENT_VARIABLES_PATH,
                    conditions,
                    Some("Reduce the environment variables, for example by storing large values in Parameter Store"),
                ));
            }
        }
    }
    diagnostics
}

/// The Region field of an ARN.
fn arn_region(arn: &str) -> Option<&str> {
    let mut fields = arn.split(':');
    if fields.next()? != "arn" {
        return None;
    }
    fields.next()?;
    fields.next()?;
    fields.next()
}

/// The Region and maximum layer ARN length to use for a literal. A configured
/// Region determines both. Otherwise, a known ARN Region determines its real
/// partition, while an unknown ARN Region gets the longest limit of any known
/// Region so only values invalid everywhere are reported.
fn lambda_layer_deployment_region_and_limit<'a>(
    configured_region: Option<&'a str>,
    layer_arn: &'a str,
) -> Option<(&'a str, usize)> {
    let region = match configured_region {
        Some(region) => region,
        None => arn_region(layer_arn)?,
    };
    let max_length = if configured_region.is_some() || is_known_region(region) {
        LAMBDA_LAYER_ARN_BASE_LENGTH + partition_for_region(region).chars().count() + region.chars().count()
    } else {
        LAMBDA_LAYER_ARN_LONGEST_KNOWN_REGION_LIMIT
    };
    Some((region, max_length))
}

fn lambda_layer_arn_length_diagnostics(m: &SemanticModel, configured_region: Option<&str>) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    for resource_type in LAMBDA_FUNCTION_RESOURCE_TYPES {
        for function_id in m.resources_of_type(resource_type) {
            for layer in list_item_scenarios(m, function_id, LAMBDA_LAYERS_PATH) {
                for layer_arn in literal_string_scenarios(m, function_id, &layer.item_path) {
                    let Some((region, max_length)) =
                        lambda_layer_deployment_region_and_limit(configured_region, &layer_arn.value)
                    else {
                        continue;
                    };
                    if layer_arn.value.chars().count() <= max_length {
                        continue;
                    }
                    let Some(conditions) =
                        m.merge_provably_reachable_conditions(function_id, &layer.conditions, &layer_arn.conditions)
                    else {
                        continue;
                    };
                    diagnostics.push(make_scenario_diagnostic(
                        "E3716",
                        &format!("'{}' is longer than {max_length} in '{region}'", layer_arn.value),
                        m,
                        function_id,
                        &layer.item_path,
                        conditions,
                        Some(&format!("Use a layer version ARN of at most {max_length} characters")),
                    ));
                }
            }
        }
    }
    diagnostics
}

/// The service field of an ARN.
fn arn_service(arn: &str) -> Option<&str> {
    let mut fields = arn.split(':');
    if fields.next()? != "arn" || !fields.next()?.starts_with("aws") {
        return None;
    }
    fields.next()
}

/// The deployments in which the property at `path` is authored with a value. A
/// value supplied by a parameter or intrinsic function still specifies the
/// property, so only `AWS::NoValue` and an omitted property count as absent.
fn json_value_has_effective_path(value: &serde_json::Value, path: &[&str]) -> bool {
    let Some((property_name, nested_path)) = path.split_first() else {
        return !value.is_null();
    };
    value.get(property_name).is_some_and(|nested| json_value_has_effective_path(nested, nested_path))
}

fn resolved_value_has_effective_path(value: &ResolvedValue, path: &[&str]) -> bool {
    let Some((property_name, nested_path)) = path.split_first() else {
        return !matches!(value, ResolvedValue::Concrete { value } if value.is_null());
    };
    match value {
        ResolvedValue::Map { entries } => entries
            .iter()
            .find(|entry| entry.key == *property_name)
            .is_some_and(|entry| resolved_value_has_effective_path(&entry.value, nested_path)),
        ResolvedValue::Concrete { value } => json_value_has_effective_path(value, path),
        _ => false,
    }
}

fn property_presence_scenarios(m: &SemanticModel, resource_id: &str, path: &str) -> Vec<HashMap<String, bool>> {
    let property_path = path.strip_prefix("Properties.").unwrap_or(path);
    let path_segments: Vec<&str> = property_path.split('.').collect();
    let Some(property_name) = path_segments.first() else {
        return Vec::new();
    };
    m.resolve_properties_scenarios_projected(resource_id, &[*property_name])
        .iter()
        .filter(|(properties, _)| resolved_value_has_effective_path(properties, &path_segments))
        .filter_map(|(_, conditions)| m.merge_provably_reachable_conditions(resource_id, conditions, &HashMap::new()))
        .collect()
}

/// The service of each literally authored event source ARN, with the
/// deployments that select it. A referenced resource's ARN is not known before
/// deployment, so its service is not judged.
fn event_source_service_scenarios(m: &SemanticModel, mapping_id: &str) -> Vec<LiteralScenario<String>> {
    literal_scenarios_with(m, mapping_id, EVENT_SOURCE_ARN_PATH, |value| {
        value.as_str().and_then(arn_service).map(String::from)
    })
}

/// Lambda reads a Kinesis stream, DynamoDB stream or Kafka topic from a position
/// the mapping names, so a mapping onto one of them is rejected without
/// `StartingPosition`. Each deployment that pairs such a source with an absent
/// position is reported once.
fn event_source_mapping_stream_starting_position_diagnostics(m: &SemanticModel) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    for mapping_id in m.resources_of_type(LAMBDA_EVENT_SOURCE_MAPPING_TYPE) {
        let mut reported_scenarios = BTreeSet::new();
        for source in event_source_service_scenarios(m, mapping_id) {
            if !STREAM_EVENT_SOURCE_SERVICES.contains(&source.value.as_str()) {
                continue;
            }
            for absence in m.property_absence_scenarios(mapping_id, STARTING_POSITION_PROPERTY) {
                let Some(conditions) = m.merge_provably_reachable_conditions(mapping_id, &source.conditions, &absence)
                else {
                    continue;
                };
                if !reported_scenarios.insert(sorted_scenario_conditions(&conditions)) {
                    continue;
                }
                diagnostics.push(make_scenario_diagnostic(
                    "E3633",
                    "'StartingPosition' is a required property",
                    m,
                    mapping_id,
                    KEY_PROPERTIES,
                    conditions,
                    Some("Set StartingPosition to TRIM_HORIZON, LATEST or AT_TIMESTAMP"),
                ));
            }
        }
    }
    diagnostics
}

/// An SQS queue has no stream position, so Lambda rejects a mapping onto a queue
/// that sets `StartingPosition`.
fn event_source_mapping_queue_starting_position_diagnostics(m: &SemanticModel) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    for mapping_id in m.resources_of_type(LAMBDA_EVENT_SOURCE_MAPPING_TYPE) {
        let mut reported_scenarios = BTreeSet::new();
        for source in event_source_service_scenarios(m, mapping_id) {
            if source.value != SQS_SERVICE {
                continue;
            }
            for presence in property_presence_scenarios(m, mapping_id, STARTING_POSITION_PATH) {
                let Some(conditions) = m.merge_provably_reachable_conditions(mapping_id, &source.conditions, &presence)
                else {
                    continue;
                };
                if !reported_scenarios.insert(sorted_scenario_conditions(&conditions)) {
                    continue;
                }
                diagnostics.push(make_scenario_diagnostic(
                    "E3634",
                    "Additional properties are not allowed ('StartingPosition')",
                    m,
                    mapping_id,
                    STARTING_POSITION_PATH,
                    conditions,
                    Some("Remove StartingPosition"),
                ));
            }
        }
    }
    diagnostics
}

/// Inline `ZipFile` code carries no package that could name its runtime, so
/// Lambda rejects a function deployed from it without `Runtime`.
fn lambda_zip_file_runtime_diagnostics(m: &SemanticModel) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    for function_id in m.resources_of_type(LAMBDA_FUNCTION_TYPE) {
        let mut reported_scenarios = BTreeSet::new();
        for zip_file in property_presence_scenarios(m, function_id, LAMBDA_CODE_ZIP_FILE_PATH) {
            for absence in m.property_absence_scenarios(function_id, LAMBDA_RUNTIME_PROPERTY) {
                let Some(conditions) = m.merge_provably_reachable_conditions(function_id, &zip_file, &absence) else {
                    continue;
                };
                if !reported_scenarios.insert(sorted_scenario_conditions(&conditions)) {
                    continue;
                }
                diagnostics.push(make_scenario_diagnostic(
                    "E3678",
                    "'Runtime' is a required property",
                    m,
                    function_id,
                    KEY_PROPERTIES,
                    conditions,
                    Some("Add Runtime"),
                ));
            }
        }
    }
    diagnostics
}

fn resolved_object_string_property<'a>(value: &'a ResolvedValue, property_name: &str) -> Option<&'a str> {
    match value {
        ResolvedValue::Map { entries } => {
            entries.iter().find(|entry| entry.key == property_name).and_then(|entry| match &entry.value {
                ResolvedValue::Concrete { value } => value.as_str(),
                _ => None,
            })
        }
        ResolvedValue::Concrete { value } => value.get(property_name)?.as_str(),
        _ => None,
    }
}

fn dynamodb_key_type_at(key_schema: &ResolvedValue, index: usize) -> Option<&str> {
    match key_schema {
        ResolvedValue::List { items } => resolved_object_string_property(items.get(index)?, "KeyType"),
        ResolvedValue::Concrete { value } => value.as_array()?.get(index)?.get("KeyType")?.as_str(),
        _ => None,
    }
}

/// On-demand tables reject nonzero table-level provisioned capacity. The
/// extension contract does not apply this check to global secondary indexes.
/// When both capacity values fail in one deployment, the first property follows
/// the schema validator's reporting order.
fn dynamodb_on_demand_throughput_diagnostics(m: &SemanticModel) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    for table_id in m.resources_of_type(DYNAMODB_TABLE_TYPE) {
        let mut reported_scenarios = BTreeSet::new();
        for billing_mode in literal_string_scenarios(m, table_id, DYNAMODB_BILLING_MODE_PATH) {
            if billing_mode.value != DYNAMODB_PAY_PER_REQUEST {
                continue;
            }
            for capacity_property in DYNAMODB_CAPACITY_PROPERTIES {
                let capacity_path = format!("{DYNAMODB_PROVISIONED_THROUGHPUT_PATH}.{capacity_property}");
                for capacity in literal_scenarios_with(m, table_id, &capacity_path, coerce_to_integer) {
                    if capacity.value == 0 {
                        continue;
                    }
                    let Some(conditions) =
                        m.merge_provably_reachable_conditions(table_id, &billing_mode.conditions, &capacity.conditions)
                    else {
                        continue;
                    };
                    if !reported_scenarios.insert(sorted_scenario_conditions(&conditions)) {
                        continue;
                    }
                    diagnostics.push(make_scenario_diagnostic(
                        "E3638",
                        "0 was expected",
                        m,
                        table_id,
                        &capacity_path,
                        conditions,
                        Some(&format!("Set {capacity_property} to 0 or remove ProvisionedThroughput")),
                    ));
                }
            }
        }
    }
    diagnostics
}

/// DynamoDB requires a composite key schema to list the partition key before
/// the optional sort key.
fn dynamodb_key_schema_order_diagnostics(m: &SemanticModel) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    for table_id in m.resources_of_type(DYNAMODB_TABLE_TYPE) {
        let mut reported = BTreeSet::new();
        for (key_schema, scenario_conditions) in m.resolve_scenarios_shared(table_id, DYNAMODB_KEY_SCHEMA_PATH).iter() {
            let Some(conditions) =
                m.merge_provably_reachable_conditions(table_id, scenario_conditions, &HashMap::new())
            else {
                continue;
            };
            for (index, expected_key_type) in DYNAMODB_KEY_TYPE_ORDER.iter().enumerate() {
                let Some(actual_key_type) = dynamodb_key_type_at(key_schema, index) else {
                    continue;
                };
                if actual_key_type == *expected_key_type {
                    continue;
                }
                let key_type_path = format!("{DYNAMODB_KEY_SCHEMA_PATH}.{index}.KeyType");
                if !reported.insert((key_type_path.clone(), sorted_scenario_conditions(&conditions))) {
                    continue;
                }
                diagnostics.push(make_scenario_diagnostic(
                    "E3002",
                    &format!("'{expected_key_type}' was expected"),
                    m,
                    table_id,
                    &key_type_path,
                    conditions.clone(),
                    Some(&format!("Set KeyType to {expected_key_type}")),
                ));
            }
        }
    }
    diagnostics
}

/// Valkey replication groups require an explicit transit-encryption setting in
/// every reachable deployment that selects the Valkey engine.
fn replication_group_valkey_transit_encryption_diagnostics(m: &SemanticModel) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    for group_id in m.resources_of_type(ELASTICACHE_REPLICATION_GROUP_TYPE) {
        let mut reported_scenarios = BTreeSet::new();
        for engine in literal_string_scenarios(m, group_id, ELASTICACHE_ENGINE_PATH) {
            if engine.value != "valkey" {
                continue;
            }
            for absence in m.property_absence_scenarios(group_id, TRANSIT_ENCRYPTION_ENABLED_PROPERTY) {
                let Some(conditions) = m.merge_provably_reachable_conditions(group_id, &engine.conditions, &absence)
                else {
                    continue;
                };
                if !reported_scenarios.insert(sorted_scenario_conditions(&conditions)) {
                    continue;
                }
                diagnostics.push(make_scenario_diagnostic(
                    "E3704",
                    "TransitEncryptionEnabled must be explicitly set when Engine is 'valkey'",
                    m,
                    group_id,
                    TRANSIT_ENCRYPTION_ENABLED_PATH,
                    conditions,
                    Some("Set TransitEncryptionEnabled explicitly in every Valkey deployment"),
                ));
            }
        }
    }
    diagnostics
}

/// The deployments in which none of the cluster's encryption sources is present,
/// so the cluster's own `StorageEncrypted` settles whether it is encrypted. A
/// source authored in only some deployments leaves the others to the cluster
/// itself; a source authored in every deployment leaves none.
fn db_cluster_own_encryption_scenarios(m: &SemanticModel, cluster_id: &str) -> Vec<HashMap<String, bool>> {
    DB_CLUSTER_ENCRYPTION_SOURCE_PROPERTIES.iter().fold(vec![HashMap::new()], |scenarios, source_property| {
        let source_absences = m.property_absence_scenarios(cluster_id, source_property);
        scenarios
            .iter()
            .flat_map(|scenario| {
                source_absences
                    .iter()
                    .filter_map(move |absence| m.merge_provably_reachable_conditions(cluster_id, scenario, absence))
            })
            .collect()
    })
}

/// The `StorageEncrypted` value a DB cluster declares in each deployment whose
/// template settles it: the literal it authors, or the unencrypted default in
/// every deployment that creates the cluster without the property, whether it is
/// omitted or an `Fn::If` branch removes it.
fn db_cluster_declared_storage_encrypted_scenarios(m: &SemanticModel, cluster_id: &str) -> Vec<LiteralScenario<bool>> {
    let default_scenarios = m
        .property_absence_scenarios(cluster_id, STORAGE_ENCRYPTED_PROPERTY)
        .into_iter()
        .map(|conditions| LiteralScenario { value: false, conditions });
    literal_scenarios_with(m, cluster_id, STORAGE_ENCRYPTED_PATH, coerce_to_bool)
        .into_iter()
        .chain(default_scenarios)
        .collect()
}

/// Whether a DB cluster's storage is encrypted in each deployment whose template
/// settles it: the deployments in which the cluster inherits nothing from a
/// snapshot, source cluster, or global database, joined with the value it
/// declares there.
fn db_cluster_storage_encrypted_scenarios(m: &SemanticModel, cluster_id: &str) -> Vec<LiteralScenario<bool>> {
    let declared_scenarios = db_cluster_declared_storage_encrypted_scenarios(m, cluster_id);
    db_cluster_own_encryption_scenarios(m, cluster_id)
        .iter()
        .flat_map(|own_encryption_conditions| {
            declared_scenarios.iter().filter_map(move |declared| {
                let conditions =
                    m.merge_provably_reachable_conditions(cluster_id, own_encryption_conditions, &declared.conditions)?;
                Some(LiteralScenario { value: declared.value, conditions })
            })
        })
        .collect()
}

/// The DB cluster manages storage encryption for its instances, and RDS rejects
/// an instance whose `StorageEncrypted` disagrees with the cluster it joins in
/// any reachable deployment.
fn db_instance_cluster_storage_encrypted_diagnostics(m: &SemanticModel) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    for instance_id in m.resources_of_type(RDS_DB_INSTANCE_TYPE) {
        let instance_scenarios = literal_scenarios_with(m, instance_id, STORAGE_ENCRYPTED_PATH, coerce_to_bool);
        for cluster_id in
            referenced_resource_scenarios(m, instance_id, "Properties.DBClusterIdentifier", RDS_DB_CLUSTER_TYPE)
        {
            let cluster_scenarios = db_cluster_storage_encrypted_scenarios(m, cluster_id.value);
            for instance in &instance_scenarios {
                for cluster in &cluster_scenarios {
                    if instance.value == cluster.value {
                        continue;
                    }
                    let Some(encryption_conditions) =
                        m.merge_provably_reachable_conditions(instance_id, &instance.conditions, &cluster.conditions)
                    else {
                        continue;
                    };
                    let Some(conditions) = m.merge_provably_reachable_conditions(
                        instance_id,
                        &encryption_conditions,
                        &cluster_id.conditions,
                    ) else {
                        continue;
                    };
                    let cluster_encryption = if cluster.value { "is encrypted" } else { "is not encrypted" };
                    diagnostics.push(make_scenario_diagnostic(
                        "E3709",
                        &format!(
                            "StorageEncrypted {} does not match DBCluster '{}', which {cluster_encryption}",
                            instance.value, cluster_id.value
                        ),
                        m,
                        instance_id,
                        STORAGE_ENCRYPTED_PATH,
                        conditions,
                        Some("Remove StorageEncrypted from the DB instance or set it to match its DB cluster"),
                    ));
                }
            }
        }
    }
    diagnostics
}

/// The deployments in which a DB instance has none of the properties that make
/// another resource manage its backups, each joined with `conditions`.
fn db_instance_standalone_scenarios(
    m: &SemanticModel,
    instance_id: &str,
    conditions: &HashMap<String, bool>,
) -> Vec<HashMap<String, bool>> {
    DB_INSTANCE_BACKUP_RETENTION_SOURCE_PROPERTIES.iter().fold(vec![conditions.clone()], |scenarios, property| {
        scenarios
            .iter()
            .flat_map(|scenario| {
                m.property_absence_scenarios(instance_id, property)
                    .into_iter()
                    .filter_map(|absence| m.merge_provably_reachable_conditions(instance_id, scenario, &absence))
            })
            .collect()
    })
}

/// RDS keeps automated backups of a standalone non-Aurora DB instance for at most
/// 35 days and rejects a longer retention period. Aurora instances, cluster
/// members and read replicas take their retention from the cluster or source
/// instance, which ignores the value they declare.
fn db_instance_backup_retention_period_diagnostics(m: &SemanticModel) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    for instance_id in m.resources_of_type(RDS_DB_INSTANCE_TYPE) {
        let mut reported_scenarios = BTreeSet::new();
        let retention_scenarios =
            literal_scenarios_with(m, instance_id, DB_INSTANCE_BACKUP_RETENTION_PERIOD_PATH, coerce_to_integer);
        for engine in literal_string_scenarios(m, instance_id, DB_INSTANCE_ENGINE_PATH) {
            if engine.value.starts_with(AURORA_ENGINE_PREFIX) {
                continue;
            }
            for retention in &retention_scenarios {
                if retention.value <= DB_INSTANCE_BACKUP_RETENTION_MAXIMUM_DAYS {
                    continue;
                }
                let Some(engine_and_retention) =
                    m.merge_provably_reachable_conditions(instance_id, &engine.conditions, &retention.conditions)
                else {
                    continue;
                };
                for conditions in db_instance_standalone_scenarios(m, instance_id, &engine_and_retention) {
                    if !reported_scenarios.insert(sorted_scenario_conditions(&conditions)) {
                        continue;
                    }
                    diagnostics.push(make_scenario_diagnostic(
                        "E3719",
                        &format!(
                            "{} exceeds maximum {DB_INSTANCE_BACKUP_RETENTION_MAXIMUM_DAYS} for a non-Aurora engine",
                            retention.value
                        ),
                        m,
                        instance_id,
                        DB_INSTANCE_BACKUP_RETENTION_PERIOD_PATH,
                        conditions,
                        Some("Set BackupRetentionPeriod to at most 35 days"),
                    ));
                }
            }
        }
    }
    diagnostics
}

fn is_valid_alarm_period(period_seconds: i64) -> bool {
    CLOUDWATCH_ALARM_SUB_MINUTE_PERIODS.contains(&period_seconds)
        || (period_seconds >= CLOUDWATCH_ALARM_MINUTE_SECONDS && period_seconds % CLOUDWATCH_ALARM_MINUTE_SECONDS == 0)
}

/// CloudWatch evaluates an alarm over periods of 10, 20, 30 or 60 seconds or a
/// whole number of minutes and rejects any other period.
fn cloudwatch_alarm_period_diagnostics(m: &SemanticModel) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    for alarm_id in m.resources_of_type(CLOUDWATCH_ALARM_TYPE) {
        for period in literal_scenarios_with(m, alarm_id, CLOUDWATCH_ALARM_PERIOD_PATH, coerce_to_integer) {
            if is_valid_alarm_period(period.value) {
                continue;
            }
            diagnostics.push(make_scenario_diagnostic(
                "E3615",
                &format!("{} is not one of [10, 20, 30, 60] or a multiple of 60", period.value),
                m,
                alarm_id,
                CLOUDWATCH_ALARM_PERIOD_PATH,
                period.conditions,
                Some("Set Period to 10, 20, 30, 60 or a multiple of 60 seconds"),
            ));
        }
    }
    diagnostics
}

/// The findings of one rule on one resource. Several scenario joins can select
/// the same deployment for the same finding, so each distinct finding is
/// reported once per deployment.
struct ScenarioFindings<'a> {
    m: &'a SemanticModel,
    resource_id: &'a str,
    rule_id: &'static str,
    reported: BTreeSet<(String, String, Vec<(String, bool)>)>,
    diagnostics: Vec<Diagnostic>,
}

impl<'a> ScenarioFindings<'a> {
    fn new(m: &'a SemanticModel, resource_id: &'a str, rule_id: &'static str) -> Self {
        Self { m, resource_id, rule_id, reported: BTreeSet::new(), diagnostics: Vec::new() }
    }

    fn report(&mut self, effective_path: &str, conditions: HashMap<String, bool>, message: &str, suggested_fix: &str) {
        let finding = (effective_path.to_string(), message.to_string(), sorted_scenario_conditions(&conditions));
        if !self.reported.insert(finding) {
            return;
        }
        self.diagnostics.push(make_scenario_diagnostic(
            self.rule_id,
            message,
            self.m,
            self.resource_id,
            effective_path,
            conditions,
            Some(suggested_fix),
        ));
    }
}

/// The deployments identified by `conditions` in which the top-level property
/// `property_name` is also authored, each as the joined assignment.
fn scenarios_with_property(
    m: &SemanticModel,
    resource_id: &str,
    conditions: &HashMap<String, bool>,
    property_name: &str,
) -> Vec<HashMap<String, bool>> {
    property_presence_scenarios(m, resource_id, &format!("{KEY_PROPERTIES}.{property_name}"))
        .iter()
        .filter_map(|presence| m.merge_provably_reachable_conditions(resource_id, conditions, presence))
        .collect()
}

/// The deployments identified by `conditions` in which the top-level property
/// `property_name` is absent, each as the joined assignment.
fn scenarios_without_property(
    m: &SemanticModel,
    resource_id: &str,
    conditions: &HashMap<String, bool>,
    property_name: &str,
) -> Vec<HashMap<String, bool>> {
    m.property_absence_scenarios(resource_id, property_name)
        .iter()
        .filter_map(|absence| m.merge_provably_reachable_conditions(resource_id, conditions, absence))
        .collect()
}

/// Whether the value at `effective_path` in the deployment `conditions` is
/// authored literally rather than supplied by a parameter or intrinsic function,
/// whose value is unknown before deployment.
fn is_authored_literal(
    m: &SemanticModel,
    resource_id: &str,
    effective_path: &str,
    conditions: &HashMap<String, bool>,
) -> bool {
    let source_path = scenario_source_path_or_effective(m, resource_id, effective_path, conditions);
    !m.is_from_intrinsic(resource_id, &source_path) && !m.is_from_parameter(resource_id, &source_path)
}

/// The named top-level properties in each provably reachable deployment of the
/// resource, rendered as JSON in which references and values unknown before
/// deployment appear as objects, so a scalar read from it was authored as one.
fn projected_properties_json_scenarios(
    m: &SemanticModel,
    resource_id: &str,
    property_names: &[&str],
) -> Vec<(serde_json::Map<String, serde_json::Value>, HashMap<String, bool>)> {
    m.resolve_properties_scenarios_projected(resource_id, property_names)
        .iter()
        .filter_map(|(properties, conditions)| {
            let conditions = m.merge_provably_reachable_conditions(resource_id, conditions, &HashMap::new())?;
            let projected = property_names
                .iter()
                .filter_map(|name| Some(((*name).to_string(), scenario_property_json(properties, name)?)))
                .collect();
            Some((projected, conditions))
        })
        .collect()
}

fn json_property_is_present(object: &serde_json::Value, property_name: &str) -> bool {
    object.get(property_name).is_some_and(|value| !value.is_null())
}

/// The value at `path` in each provably reachable deployment that satisfies
/// `conditions`, with every nested `Fn::If` expanded and rendered as JSON in which
/// references and values unknown before deployment appear as objects, so a scalar
/// read from it was authored as one. Only the conditions that select this value
/// join `conditions`, so sibling values never multiply the scenarios.
fn rendered_value_scenarios(
    m: &SemanticModel,
    resource_id: &str,
    path: &str,
    conditions: &HashMap<String, bool>,
) -> Vec<(serde_json::Value, HashMap<String, bool>)> {
    m.resolve_scenarios_shared(resource_id, path)
        .iter()
        .filter_map(|(value, value_conditions)| {
            let conditions = m.merge_provably_reachable_conditions(resource_id, conditions, value_conditions)?;
            Some((resolved_to_route53_scenario_json(value), conditions))
        })
        .collect()
}

/// RDS rejects a cluster member that sets storage or a master password, and the
/// DB cluster manages the remaining settings for every Aurora instance, so a
/// value declared on the instance has no effect.
fn aurora_instance_cluster_managed_property_diagnostics(m: &SemanticModel) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    for instance_id in m.resources_of_type(RDS_DB_INSTANCE_TYPE) {
        let mut findings = ScenarioFindings::new(m, instance_id, "E3682");
        for engine in literal_string_scenarios(m, instance_id, DB_INSTANCE_ENGINE_PATH) {
            if !engine.value.starts_with(AURORA_ENGINE_PREFIX) {
                continue;
            }
            for property_name in AURORA_INSTANCE_CLUSTER_MANAGED_PROPERTIES {
                for conditions in scenarios_with_property(m, instance_id, &engine.conditions, property_name) {
                    findings.report(
                        &format!("{KEY_PROPERTIES}.{property_name}"),
                        conditions,
                        &format!(
                            "'{property_name}' is not allowed for Aurora DB instance engine '{}'; the DB cluster manages it",
                            engine.value
                        ),
                        &format!("Remove {property_name} from the DB instance and configure it on the DB cluster"),
                    );
                }
            }
        }
        diagnostics.append(&mut findings.diagnostics);
    }
    diagnostics
}

/// The values of a string-valued top-level property that fall outside
/// `allowed_values`, in each provably reachable deployment that authors one
/// literally and satisfies `conditions`.
fn literal_values_outside(
    m: &SemanticModel,
    resource_id: &str,
    path: &str,
    allowed_values: &[&str],
    conditions: &HashMap<String, bool>,
) -> Vec<LiteralScenario<String>> {
    literal_string_scenarios(m, resource_id, path)
        .into_iter()
        .filter(|scenario| !allowed_values.contains(&scenario.value.as_str()))
        .filter_map(|scenario| {
            let conditions = m.merge_provably_reachable_conditions(resource_id, conditions, &scenario.conditions)?;
            Some(LiteralScenario { value: scenario.value, conditions })
        })
        .collect()
}

/// An Aurora DB cluster manages its storage volume and its instances carry their
/// own class and network settings, so the storage, class and accessibility
/// properties of a Multi-AZ DB cluster are rejected, and its storage type is one
/// of the Aurora types.
fn aurora_cluster_configuration_diagnostics(m: &SemanticModel) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    for cluster_id in m.resources_of_type(RDS_DB_CLUSTER_TYPE) {
        let mut findings = ScenarioFindings::new(m, cluster_id, "E3693");
        for engine in literal_string_scenarios(m, cluster_id, DB_CLUSTER_ENGINE_PATH) {
            if !AURORA_CLUSTER_ENGINES.contains(&engine.value.as_str()) {
                continue;
            }
            for property_name in AURORA_CLUSTER_MULTI_AZ_ONLY_PROPERTIES {
                for conditions in scenarios_with_property(m, cluster_id, &engine.conditions, property_name) {
                    findings.report(
                        &format!("{KEY_PROPERTIES}.{property_name}"),
                        conditions,
                        &format!("'{property_name}' is not allowed for Aurora DB cluster engine '{}'", engine.value),
                        &format!("Remove {property_name}"),
                    );
                }
            }
            for storage_type in literal_values_outside(
                m,
                cluster_id,
                DB_CLUSTER_STORAGE_TYPE_PATH,
                &AURORA_CLUSTER_STORAGE_TYPES,
                &engine.conditions,
            ) {
                findings.report(
                    DB_CLUSTER_STORAGE_TYPE_PATH,
                    storage_type.conditions,
                    &format!(
                        "'{}' is not one of {} for Aurora DB cluster engine '{}'",
                        storage_type.value,
                        render_str_list(AURORA_CLUSTER_STORAGE_TYPES),
                        engine.value
                    ),
                    "Set StorageType to aurora or aurora-iopt1",
                );
            }
        }
        diagnostics.append(&mut findings.diagnostics);
    }
    diagnostics
}

/// A Multi-AZ DB cluster provisions a class of instances with their own storage,
/// so it requires the class, storage and provisioned IOPS that Aurora clusters
/// manage themselves and rejects the Aurora-only settings. A read replica takes
/// its storage from the replication source.
fn multi_az_cluster_configuration_diagnostics(m: &SemanticModel) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    for cluster_id in m.resources_of_type(RDS_DB_CLUSTER_TYPE) {
        let mut findings = ScenarioFindings::new(m, cluster_id, "E3692");
        for engine in literal_string_scenarios(m, cluster_id, DB_CLUSTER_ENGINE_PATH) {
            if !MULTI_AZ_CLUSTER_ENGINES.contains(&engine.value.as_str()) {
                continue;
            }
            let cluster_kind = format!("Multi-AZ DB cluster engine '{}'", engine.value);
            for property_name in MULTI_AZ_CLUSTER_AURORA_ONLY_PROPERTIES {
                for conditions in scenarios_with_property(m, cluster_id, &engine.conditions, property_name) {
                    findings.report(
                        &format!("{KEY_PROPERTIES}.{property_name}"),
                        conditions,
                        &format!("'{property_name}' is not allowed for {cluster_kind}"),
                        &format!("Remove {property_name}"),
                    );
                }
            }
            for storage_type in literal_values_outside(
                m,
                cluster_id,
                DB_CLUSTER_STORAGE_TYPE_PATH,
                &MULTI_AZ_CLUSTER_STORAGE_TYPES,
                &engine.conditions,
            ) {
                findings.report(
                    DB_CLUSTER_STORAGE_TYPE_PATH,
                    storage_type.conditions,
                    &format!(
                        "'{}' is not one of {} for {cluster_kind}",
                        storage_type.value,
                        render_str_list(MULTI_AZ_CLUSTER_STORAGE_TYPES)
                    ),
                    "Set StorageType to io1, io2 or gp3",
                );
            }
            for conditions in
                scenarios_without_property(m, cluster_id, &engine.conditions, DB_CLUSTER_INSTANCE_CLASS_PROPERTY)
            {
                findings.report(
                    KEY_PROPERTIES,
                    conditions,
                    &format!("'{DB_CLUSTER_INSTANCE_CLASS_PROPERTY}' is a required property for {cluster_kind}"),
                    "Add DBClusterInstanceClass",
                );
            }
            for replica in
                scenarios_with_property(m, cluster_id, &engine.conditions, DB_CLUSTER_REPLICATION_SOURCE_PROPERTY)
            {
                for conditions in
                    scenarios_with_property(m, cluster_id, &replica, DB_CLUSTER_ALLOCATED_STORAGE_PROPERTY)
                {
                    findings.report(
                        &format!("{KEY_PROPERTIES}.{DB_CLUSTER_ALLOCATED_STORAGE_PROPERTY}"),
                        conditions,
                        &format!(
                            "'{DB_CLUSTER_ALLOCATED_STORAGE_PROPERTY}' is not allowed on a Multi-AZ DB cluster read replica ({DB_CLUSTER_REPLICATION_SOURCE_PROPERTY} is set)"
                        ),
                        "Remove AllocatedStorage; the replica takes its storage from the replication source",
                    );
                }
            }
            for standalone in
                scenarios_without_property(m, cluster_id, &engine.conditions, DB_CLUSTER_REPLICATION_SOURCE_PROPERTY)
            {
                for conditions in
                    scenarios_without_property(m, cluster_id, &standalone, DB_CLUSTER_ALLOCATED_STORAGE_PROPERTY)
                {
                    findings.report(
                        KEY_PROPERTIES,
                        conditions,
                        &format!("'{DB_CLUSTER_ALLOCATED_STORAGE_PROPERTY}' is a required property for {cluster_kind}"),
                        "Add AllocatedStorage",
                    );
                }
            }
            for storage_type in literal_string_scenarios(m, cluster_id, DB_CLUSTER_STORAGE_TYPE_PATH) {
                if !MULTI_AZ_CLUSTER_PROVISIONED_IOPS_STORAGE_TYPES.contains(&storage_type.value.as_str()) {
                    continue;
                }
                let Some(provisioned) =
                    m.merge_provably_reachable_conditions(cluster_id, &engine.conditions, &storage_type.conditions)
                else {
                    continue;
                };
                for conditions in scenarios_without_property(m, cluster_id, &provisioned, DB_CLUSTER_IOPS_PROPERTY) {
                    findings.report(
                        KEY_PROPERTIES,
                        conditions,
                        &format!(
                            "'{DB_CLUSTER_IOPS_PROPERTY}' is a required property when {DB_CLUSTER_STORAGE_TYPE_PROPERTY} is '{}'",
                            storage_type.value
                        ),
                        "Add Iops",
                    );
                }
            }
            for default_storage in
                scenarios_without_property(m, cluster_id, &engine.conditions, DB_CLUSTER_STORAGE_TYPE_PROPERTY)
            {
                for conditions in scenarios_without_property(m, cluster_id, &default_storage, DB_CLUSTER_IOPS_PROPERTY)
                {
                    findings.report(
                        KEY_PROPERTIES,
                        conditions,
                        &format!(
                            "'{DB_CLUSTER_IOPS_PROPERTY}' is a required property when {DB_CLUSTER_STORAGE_TYPE_PROPERTY} is omitted; Multi-AZ DB clusters default to io1 storage"
                        ),
                        "Add Iops or set StorageType to gp3",
                    );
                }
            }
        }
        diagnostics.append(&mut findings.diagnostics);
    }
    diagnostics
}

/// `ScalingConfiguration` configures Aurora Serverless v1, which only the
/// `serverless` engine mode runs, and `ServerlessV2ScalingConfiguration`
/// configures Serverless v2 instances, which that mode cannot host. An omitted
/// engine mode defaults to `provisioned`.
fn db_cluster_scaling_configuration_diagnostics(m: &SemanticModel) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    for cluster_id in m.resources_of_type(RDS_DB_CLUSTER_TYPE) {
        let mut findings = ScenarioFindings::new(m, cluster_id, "E3686");
        for engine_mode in literal_string_scenarios(m, cluster_id, DB_CLUSTER_ENGINE_MODE_PATH) {
            let rejected_property = match engine_mode.value.as_str() {
                DB_CLUSTER_PROVISIONED_ENGINE_MODE => DB_CLUSTER_SERVERLESS_V1_SCALING_PROPERTY,
                DB_CLUSTER_SERVERLESS_ENGINE_MODE => DB_CLUSTER_SERVERLESS_V2_SCALING_PROPERTY,
                _ => continue,
            };
            for conditions in scenarios_with_property(m, cluster_id, &engine_mode.conditions, rejected_property) {
                findings.report(
                    &format!("{KEY_PROPERTIES}.{rejected_property}"),
                    conditions,
                    &format!(
                        "'{rejected_property}' is not allowed when {DB_CLUSTER_ENGINE_MODE_PROPERTY} is '{}'",
                        engine_mode.value
                    ),
                    &format!("Remove {rejected_property}"),
                );
            }
        }
        for default_mode in m.property_absence_scenarios(cluster_id, DB_CLUSTER_ENGINE_MODE_PROPERTY) {
            for conditions in
                scenarios_with_property(m, cluster_id, &default_mode, DB_CLUSTER_SERVERLESS_V1_SCALING_PROPERTY)
            {
                findings.report(
                    &format!("{KEY_PROPERTIES}.{DB_CLUSTER_SERVERLESS_V1_SCALING_PROPERTY}"),
                    conditions,
                    &format!(
                        "'{DB_CLUSTER_SERVERLESS_V1_SCALING_PROPERTY}' is not allowed when {DB_CLUSTER_ENGINE_MODE_PROPERTY} is omitted; the default engine mode is provisioned"
                    ),
                    "Set EngineMode to serverless or remove ScalingConfiguration",
                );
            }
        }
        diagnostics.append(&mut findings.diagnostics);
    }
    diagnostics
}

/// A Lambda target group routes to a function instead of a network address, so
/// it rejects the port, protocol, VPC and health check settings that describe
/// one, and every other target type requires the port, protocol and VPC.
fn target_group_target_type_diagnostics(m: &SemanticModel) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    for target_group_id in m.resources_of_type(TARGET_GROUP_TYPE) {
        let mut findings = ScenarioFindings::new(m, target_group_id, "E3681");
        for target_type in literal_string_scenarios(m, target_group_id, TARGET_GROUP_TARGET_TYPE_PATH) {
            if target_type.value == LAMBDA_TARGET_TYPE {
                for property_name in LAMBDA_TARGET_GROUP_REJECTED_PROPERTIES {
                    for conditions in
                        scenarios_with_property(m, target_group_id, &target_type.conditions, property_name)
                    {
                        findings.report(
                            &format!("{KEY_PROPERTIES}.{property_name}"),
                            conditions,
                            &format!("'{property_name}' is not allowed when TargetType is '{LAMBDA_TARGET_TYPE}'"),
                            &format!("Remove {property_name}"),
                        );
                    }
                }
                continue;
            }
            for property_name in TARGET_GROUP_NETWORK_PROPERTIES {
                for conditions in scenarios_without_property(m, target_group_id, &target_type.conditions, property_name)
                {
                    findings.report(
                        KEY_PROPERTIES,
                        conditions,
                        &format!("'{property_name}' is a required property when TargetType is '{}'", target_type.value),
                        &format!("Add {property_name}"),
                    );
                }
            }
        }
        diagnostics.append(&mut findings.diagnostics);
    }
    diagnostics
}

fn json_object_has_properties(value: &serde_json::Value) -> bool {
    value.as_object().is_some_and(|object| !object.is_empty())
}

/// Only HTTP and HTTPS health checks read a response code, so a target group
/// whose health check uses another protocol rejects a `Matcher` with codes and
/// the HTTP `ProtocolVersion`.
fn target_group_health_check_protocol_diagnostics(m: &SemanticModel) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    for target_group_id in m.resources_of_type(TARGET_GROUP_TYPE) {
        let mut findings = ScenarioFindings::new(m, target_group_id, "E3684");
        for health_check_protocol in
            literal_string_scenarios(m, target_group_id, TARGET_GROUP_HEALTH_CHECK_PROTOCOL_PATH)
        {
            if HTTP_HEALTH_CHECK_PROTOCOLS.contains(&health_check_protocol.value.as_str()) {
                continue;
            }
            for (properties, matcher_conditions) in
                projected_properties_json_scenarios(m, target_group_id, &[TARGET_GROUP_MATCHER_PROPERTY])
            {
                if !properties.get(TARGET_GROUP_MATCHER_PROPERTY).is_some_and(json_object_has_properties) {
                    continue;
                }
                let Some(conditions) = m.merge_provably_reachable_conditions(
                    target_group_id,
                    &health_check_protocol.conditions,
                    &matcher_conditions,
                ) else {
                    continue;
                };
                findings.report(
                    TARGET_GROUP_MATCHER_PATH,
                    conditions,
                    &format!("'Matcher' is not allowed when HealthCheckProtocol is '{}'", health_check_protocol.value),
                    "Remove Matcher or use an HTTP or HTTPS health check",
                );
            }
            for conditions in scenarios_with_property(
                m,
                target_group_id,
                &health_check_protocol.conditions,
                TARGET_GROUP_PROTOCOL_VERSION_PROPERTY,
            ) {
                findings.report(
                    TARGET_GROUP_PROTOCOL_VERSION_PATH,
                    conditions,
                    &format!(
                        "'ProtocolVersion' is not allowed when HealthCheckProtocol is '{}'",
                        health_check_protocol.value
                    ),
                    "Remove ProtocolVersion or use an HTTP or HTTPS health check",
                );
            }
        }
        diagnostics.append(&mut findings.diagnostics);
    }
    diagnostics
}

/// The `awslogs` driver ships container logs to a CloudWatch Logs group in a
/// region, so ECS rejects a container that selects it without naming both in
/// its options.
fn container_awslogs_options_diagnostics(m: &SemanticModel) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    for task_definition_id in m.resources_of_type(ECS_TASK_DEFINITION_TYPE) {
        let mut findings = ScenarioFindings::new(m, task_definition_id, "E3046");
        for container in
            list_item_scenarios(m, task_definition_id, &format!("{KEY_PROPERTIES}.{CONTAINER_DEFINITIONS_PROPERTY}"))
        {
            let log_configuration_path = format!("{}.{CONTAINER_LOG_CONFIGURATION_PROPERTY}", container.item_path);
            let log_driver_path = format!("{log_configuration_path}.{LOG_DRIVER_PROPERTY}");
            for (log_configuration, conditions) in
                rendered_value_scenarios(m, task_definition_id, &log_configuration_path, &container.conditions)
            {
                if log_configuration.get(LOG_DRIVER_PROPERTY).and_then(|value| value.as_str())
                    != Some(AWSLOGS_LOG_DRIVER)
                    || !is_authored_literal(m, task_definition_id, &log_driver_path, &conditions)
                {
                    continue;
                }
                let Some(options) = log_configuration.get(LOG_OPTIONS_PROPERTY).filter(|value| !value.is_null()) else {
                    findings.report(
                        &log_configuration_path,
                        conditions.clone(),
                        &format!("'{LOG_OPTIONS_PROPERTY}' is a required property when {LOG_DRIVER_PROPERTY} is '{AWSLOGS_LOG_DRIVER}'"),
                        "Add Options with awslogs-group and awslogs-region",
                    );
                    continue;
                };
                if !options.is_object() {
                    continue;
                }
                for option_name in AWSLOGS_REQUIRED_OPTIONS {
                    if json_property_is_present(options, option_name) {
                        continue;
                    }
                    findings.report(
                        &format!("{log_configuration_path}.{LOG_OPTIONS_PROPERTY}"),
                        conditions.clone(),
                        &format!("'{option_name}' is a required property when {LOG_DRIVER_PROPERTY} is '{AWSLOGS_LOG_DRIVER}'"),
                        &format!("Add the {option_name} option"),
                    );
                }
            }
        }
        diagnostics.append(&mut findings.diagnostics);
    }
    diagnostics
}

/// Reports each address specification in the list at `list_path` that marks its
/// address primary, in the deployments identified by `conditions`.
fn report_primary_address_conflicts(
    findings: &mut ScenarioFindings<'_>,
    list_path: &str,
    conditions: &HashMap<String, bool>,
) {
    const PRIMARY_CONFLICT_MESSAGE: &str = "'Primary' cannot be true when 'PrivateIpAddress' is specified";
    const PRIMARY_CONFLICT_FIX: &str = "Remove PrivateIpAddress or set Primary to false";
    let (m, resource_id) = (findings.m, findings.resource_id);
    for specification in list_item_scenarios(m, resource_id, list_path) {
        let Some(conditions) =
            m.merge_provably_reachable_conditions(resource_id, conditions, &specification.conditions)
        else {
            continue;
        };
        let primary_path = format!("{}.{PRIMARY_PRIVATE_IP_PROPERTY}", specification.item_path);
        for (primary, conditions) in rendered_value_scenarios(m, resource_id, &primary_path, &conditions) {
            if coerce_to_bool(&primary) == Some(true) && is_authored_literal(m, resource_id, &primary_path, &conditions)
            {
                findings.report(&primary_path, conditions, PRIMARY_CONFLICT_MESSAGE, PRIMARY_CONFLICT_FIX);
            }
        }
    }
}

/// A resource's `PrivateIpAddress` is already its primary address, so EC2 rejects
/// a second designation of a primary address beside it: an address marked
/// `Primary` in its own address list, and for an instance also a network
/// interface that carries its own `PrivateIpAddress` or a primary address.
fn private_ip_address_primary_conflict_diagnostics(m: &SemanticModel) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    for resource_type in [EC2_INSTANCE_TYPE, EC2_NETWORK_INTERFACE_TYPE] {
        for resource_id in m.resources_of_type(resource_type) {
            let mut findings = ScenarioFindings::new(m, resource_id, "E3674");
            for address_present in
                property_presence_scenarios(m, resource_id, &format!("{KEY_PROPERTIES}.{PRIVATE_IP_ADDRESS_PROPERTY}"))
            {
                report_primary_address_conflicts(
                    &mut findings,
                    &format!("{KEY_PROPERTIES}.{PRIVATE_IP_ADDRESSES_PROPERTY}"),
                    &address_present,
                );
                if resource_type != EC2_INSTANCE_TYPE {
                    continue;
                }
                for interface in
                    list_item_scenarios(m, resource_id, &format!("{KEY_PROPERTIES}.{NETWORK_INTERFACES_PROPERTY}"))
                {
                    let Some(conditions) =
                        m.merge_provably_reachable_conditions(resource_id, &address_present, &interface.conditions)
                    else {
                        continue;
                    };
                    let interface_address_path = format!("{}.{PRIVATE_IP_ADDRESS_PROPERTY}", interface.item_path);
                    for (address, conditions) in
                        rendered_value_scenarios(m, resource_id, &interface_address_path, &conditions)
                    {
                        if address.is_null() {
                            continue;
                        }
                        findings.report(
                            &interface_address_path,
                            conditions,
                            "'PrivateIpAddress' is not allowed in a network interface when the instance specifies 'PrivateIpAddress'",
                            "Specify the private IP address on the instance or on the network interface, not both",
                        );
                    }
                    report_primary_address_conflicts(
                        &mut findings,
                        &format!("{}.{PRIVATE_IP_ADDRESSES_PROPERTY}", interface.item_path),
                        &conditions,
                    );
                }
            }
            diagnostics.append(&mut findings.diagnostics);
        }
    }
    diagnostics
}

/// How a security group rule's ports pair when one of them is `-1`: a TCP or UDP
/// rule that opens every port must say so at both ends, an ICMP rule that
/// matches every type must also match every code, and a rule for every protocol
/// carries no port constraint.
enum AllPortsPairing {
    BothDirections,
    FromPortOnly,
    Unconstrained,
}

fn all_ports_pairing(protocol: Option<&serde_json::Value>) -> AllPortsPairing {
    match protocol.and_then(coerce_to_string).map(|protocol| protocol.to_ascii_lowercase()) {
        Some(protocol) if protocol == ALL_PROTOCOLS => AllPortsPairing::Unconstrained,
        Some(protocol) if ICMP_PROTOCOLS.contains(&protocol.as_str()) => AllPortsPairing::FromPortOnly,
        _ => AllPortsPairing::BothDirections,
    }
}

/// The port the rule at `rule_path` authors literally under `property_name`:
/// `Some(Some(port))` for a literal, `Some(None)` for an absent port, and `None`
/// for a value unknown before deployment.
fn literal_rule_port(
    m: &SemanticModel,
    resource_id: &str,
    rule: &serde_json::Value,
    rule_path: &str,
    property_name: &str,
    conditions: &HashMap<String, bool>,
) -> Option<Option<i64>> {
    let Some(authored) = rule.get(property_name).filter(|value| !value.is_null()) else {
        return Some(None);
    };
    let port = coerce_to_integer(authored)?;
    is_authored_literal(m, resource_id, &format!("{rule_path}.{property_name}"), conditions).then_some(Some(port))
}

/// Reports the rule at `rule_path` when the port named by `all_ports_property` is
/// `-1` and the one named by `paired_property` is not.
fn report_unpaired_all_ports(
    findings: &mut ScenarioFindings<'_>,
    rule: &serde_json::Value,
    rule_path: &str,
    conditions: &HashMap<String, bool>,
    all_ports_property: &str,
    paired_property: &str,
) {
    let rule_ports =
        |property_name| literal_rule_port(findings.m, findings.resource_id, rule, rule_path, property_name, conditions);
    let (Some(all_ports), Some(paired)) = (rule_ports(all_ports_property), rule_ports(paired_property)) else {
        return;
    };
    if all_ports != Some(ALL_PORTS) || paired == Some(ALL_PORTS) {
        return;
    }
    let message = format!("{paired_property} must be {ALL_PORTS} when {all_ports_property} is {ALL_PORTS}");
    let suggested_fix = format!("Set {paired_property} to {ALL_PORTS}");
    let anchor_path = match paired {
        Some(_) => format!("{rule_path}.{paired_property}"),
        None => rule_path.to_string(),
    };
    findings.report(&anchor_path, conditions.clone(), &message, &suggested_fix);
}

fn security_group_rule_all_ports_findings(
    findings: &mut ScenarioFindings<'_>,
    rule: &serde_json::Value,
    rule_path: &str,
    conditions: &HashMap<String, bool>,
) {
    let protocol = rule.get(IP_PROTOCOL_PROPERTY).filter(|value| !value.is_null());
    if protocol.is_some()
        && !is_authored_literal(
            findings.m,
            findings.resource_id,
            &format!("{rule_path}.{IP_PROTOCOL_PROPERTY}"),
            conditions,
        )
    {
        return;
    }
    match all_ports_pairing(protocol) {
        AllPortsPairing::Unconstrained => {}
        AllPortsPairing::FromPortOnly => {
            report_unpaired_all_ports(findings, rule, rule_path, conditions, FROM_PORT_PROPERTY, TO_PORT_PROPERTY);
        }
        AllPortsPairing::BothDirections => {
            report_unpaired_all_ports(findings, rule, rule_path, conditions, FROM_PORT_PROPERTY, TO_PORT_PROPERTY);
            report_unpaired_all_ports(findings, rule, rule_path, conditions, TO_PORT_PROPERTY, FROM_PORT_PROPERTY);
        }
    }
}

/// The protocol and ports of the inline rule at `rule_path`, joined into one
/// object per provably reachable deployment that satisfies `conditions`. Each
/// field is rendered on its own so the rule's other fields never multiply the
/// scenarios, and a field with no authored value renders as null so the pairing
/// check can tell an absent port from one unknown before deployment.
fn security_group_rule_port_scenarios(
    m: &SemanticModel,
    group_id: &str,
    rule_path: &str,
    conditions: &HashMap<String, bool>,
    port_properties: &[&str],
) -> Vec<(serde_json::Value, HashMap<String, bool>)> {
    let seed: Vec<(serde_json::Map<String, serde_json::Value>, HashMap<String, bool>)> =
        vec![(serde_json::Map::new(), conditions.clone())];
    port_properties
        .iter()
        .fold(seed, |scenarios, property| {
            scenarios
                .into_iter()
                .flat_map(|(fields, conditions)| {
                    let mut values =
                        rendered_value_scenarios(m, group_id, &format!("{rule_path}.{property}"), &conditions);
                    if values.is_empty() {
                        values.push((serde_json::Value::Null, conditions));
                    }
                    values.into_iter().map(move |(value, conditions)| {
                        let mut fields = fields.clone();
                        fields.insert((*property).to_string(), value);
                        (fields, conditions)
                    })
                })
                .collect()
        })
        .into_iter()
        .map(|(fields, conditions)| (serde_json::Value::Object(fields), conditions))
        .collect()
}

/// A port of `-1` opens every port of a TCP or UDP rule, or every ICMP type or
/// code, only when the paired port agrees, so EC2 rejects a rule that pairs it
/// with a specific port. Every inline rule of a security group and every
/// standalone rule resource is judged in each provably reachable deployment.
fn security_group_all_ports_diagnostics(m: &SemanticModel) -> Vec<Diagnostic> {
    const RULE_PROPERTIES: [&str; 3] = [IP_PROTOCOL_PROPERTY, FROM_PORT_PROPERTY, TO_PORT_PROPERTY];
    let mut diagnostics = Vec::new();
    for group_id in m.resources_of_type(EC2_SECURITY_GROUP_TYPE) {
        let mut findings = ScenarioFindings::new(m, group_id, "E3688");
        for direction in SECURITY_GROUP_RULE_DIRECTIONS {
            for rule in list_item_scenarios(m, group_id, &format!("{KEY_PROPERTIES}.{direction}")) {
                for (ports, conditions) in
                    security_group_rule_port_scenarios(m, group_id, &rule.item_path, &rule.conditions, &RULE_PROPERTIES)
                {
                    security_group_rule_all_ports_findings(&mut findings, &ports, &rule.item_path, &conditions);
                }
            }
        }
        diagnostics.append(&mut findings.diagnostics);
    }
    for rule_type in SECURITY_GROUP_RULE_TYPES {
        for rule_id in m.resources_of_type(rule_type) {
            let mut findings = ScenarioFindings::new(m, rule_id, "E3688");
            for (properties, conditions) in projected_properties_json_scenarios(m, rule_id, &RULE_PROPERTIES) {
                let rule = serde_json::Value::Object(properties);
                security_group_rule_all_ports_findings(&mut findings, &rule, KEY_PROPERTIES, &conditions);
            }
            diagnostics.append(&mut findings.diagnostics);
        }
    }
    diagnostics
}

/// Every place a listener rule names a target group, with the deployments that
/// author it: an action's `TargetGroupArn` and each target group of a weighted
/// `ForwardConfig`, whose own list conditions are merged into the action's.
fn listener_rule_target_group_paths(m: &SemanticModel, rule_id: &str) -> Vec<ListItemScenario> {
    let mut target_group_paths = Vec::new();
    for action in list_item_scenarios(m, rule_id, "Properties.Actions") {
        target_group_paths.push(ListItemScenario {
            item_path: format!("{}.TargetGroupArn", action.item_path),
            conditions: action.conditions.clone(),
        });
        let forward_target_groups_path = format!("{}.ForwardConfig.TargetGroups", action.item_path);
        for target_group in list_item_scenarios(m, rule_id, &forward_target_groups_path) {
            let Some(conditions) =
                m.merge_provably_reachable_conditions(rule_id, &action.conditions, &target_group.conditions)
            else {
                continue;
            };
            target_group_paths
                .push(ListItemScenario { item_path: format!("{}.TargetGroupArn", target_group.item_path), conditions });
        }
    }
    target_group_paths
}

/// Only Gateway Load Balancers support GENEVE target groups, and they have no
/// listener rules, so a listener rule cannot forward to one. A target group is
/// reported once per deployment in which a rule forwards to it as GENEVE.
fn listener_rule_geneve_target_group_diagnostics(m: &SemanticModel) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    let mut reported_target_group_scenarios = BTreeSet::new();
    for rule_id in m.resources_of_type(LISTENER_RULE_TYPE) {
        for target_group_path in listener_rule_target_group_paths(m, rule_id) {
            for target_group in
                referenced_resource_scenarios(m, rule_id, &target_group_path.item_path, TARGET_GROUP_TYPE)
            {
                let Some(forwarding_conditions) = m.merge_provably_reachable_conditions(
                    rule_id,
                    &target_group_path.conditions,
                    &target_group.conditions,
                ) else {
                    continue;
                };
                for protocol in literal_string_scenarios(m, target_group.value, TARGET_GROUP_PROTOCOL_PATH) {
                    if protocol.value != GENEVE_PROTOCOL {
                        continue;
                    }
                    let Some(conditions) =
                        m.merge_provably_reachable_conditions(rule_id, &forwarding_conditions, &protocol.conditions)
                    else {
                        continue;
                    };
                    if !reported_target_group_scenarios
                        .insert((target_group.value.to_string(), sorted_scenario_conditions(&conditions)))
                    {
                        continue;
                    }
                    diagnostics.push(make_scenario_diagnostic(
                        "E3711",
                        "Listener rules cannot forward to this target group because only Gateway Load Balancers \
                         support the GENEVE protocol",
                        m,
                        target_group.value,
                        TARGET_GROUP_PROTOCOL_PATH,
                        conditions,
                        Some("Forward the listener rule to a target group whose protocol its load balancer supports"),
                    ));
                }
            }
        }
    }
    diagnostics
}

/// The deployments in which a scaling policy uses target tracking.
fn target_tracking_policy_scenarios(m: &SemanticModel, policy_id: &str) -> Vec<HashMap<String, bool>> {
    literal_string_scenarios(m, policy_id, SCALING_POLICY_TYPE_PATH)
        .into_iter()
        .filter(|policy_type| policy_type.value == TARGET_TRACKING_SCALING_POLICY)
        .map(|policy_type| policy_type.conditions)
        .collect()
}

/// A target tracking policy can only scale a group whose maximum size is greater
/// than its minimum size, so every reachable deployment that pairs such a policy
/// with a group that cannot grow is reported once, however many policies track
/// the group there.
fn target_tracking_scaling_group_size_diagnostics(m: &SemanticModel) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    let mut reported_findings = BTreeSet::new();
    for policy_id in m.resources_of_type(SCALING_POLICY_TYPE) {
        let policy_scenarios = target_tracking_policy_scenarios(m, policy_id);
        if policy_scenarios.is_empty() {
            continue;
        }
        for group in
            referenced_resource_scenarios(m, policy_id, "Properties.AutoScalingGroupName", AUTO_SCALING_GROUP_TYPE)
        {
            let group_id = group.value;
            let max_sizes = literal_scenarios_with(m, group_id, AUTO_SCALING_GROUP_MAX_SIZE_PATH, coerce_to_integer);
            for min_size in literal_scenarios_with(m, group_id, AUTO_SCALING_GROUP_MIN_SIZE_PATH, coerce_to_integer) {
                for max_size in &max_sizes {
                    if max_size.value > min_size.value {
                        continue;
                    }
                    let Some(size_conditions) =
                        m.merge_provably_reachable_conditions(group_id, &min_size.conditions, &max_size.conditions)
                    else {
                        continue;
                    };
                    for policy_conditions in &policy_scenarios {
                        let Some(policy_and_group_conditions) =
                            m.merge_provably_reachable_conditions(group_id, policy_conditions, &group.conditions)
                        else {
                            continue;
                        };
                        let Some(conditions) = m.merge_provably_reachable_conditions(
                            group_id,
                            &size_conditions,
                            &policy_and_group_conditions,
                        ) else {
                            continue;
                        };
                        if !reported_findings.insert((
                            group_id,
                            max_size.value,
                            min_size.value,
                            sorted_scenario_conditions(&conditions),
                        )) {
                            continue;
                        }
                        diagnostics.push(make_scenario_diagnostic(
                            "E3712",
                            &format!(
                                "MaxSize {} must be greater than MinSize {} for a TargetTrackingScaling policy to \
                                 scale the group",
                                max_size.value, min_size.value
                            ),
                            m,
                            group_id,
                            AUTO_SCALING_GROUP_MAX_SIZE_PATH,
                            conditions,
                            Some("Set MaxSize greater than MinSize so the target tracking policy can scale the group"),
                        ));
                    }
                }
            }
        }
    }
    diagnostics
}

/// The deployments in which a service launches on Fargate: those that select the
/// FARGATE launch type, those whose capacity provider strategy places tasks on
/// the FARGATE or FARGATE_SPOT capacity provider, and those that set neither and
/// so place tasks with the default strategy of their cluster. A strategy that
/// places tasks on both Fargate providers runs on Fargate once, so each
/// deployment appears once.
fn fargate_service_scenarios<'a>(
    m: &'a SemanticModel,
    service_id: &str,
    default_fargate_scenarios_by_cluster: &BTreeMap<&'a str, Vec<HashMap<String, bool>>>,
) -> Vec<HashMap<String, bool>> {
    let launch_type_scenarios = literal_string_scenarios(m, service_id, ECS_SERVICE_LAUNCH_TYPE_PATH)
        .into_iter()
        .filter(|launch_type| launch_type.value == FARGATE_LAUNCH_TYPE)
        .map(|launch_type| launch_type.conditions);
    let capacity_provider_scenarios =
        fargate_strategy_placement_scenarios(m, service_id, ECS_SERVICE_CAPACITY_PROVIDER_STRATEGY_PATH);
    let cluster_default_scenarios =
        cluster_default_fargate_placement_scenarios(m, service_id, default_fargate_scenarios_by_cluster);
    let mut distinct_scenarios = BTreeSet::new();
    launch_type_scenarios
        .chain(capacity_provider_scenarios)
        .chain(cluster_default_scenarios)
        .filter(|conditions| distinct_scenarios.insert(sorted_scenario_conditions(conditions)))
        .collect()
}

/// The deployments in which the capacity provider strategy at `strategy_path` of
/// the resource places tasks on the FARGATE or FARGATE_SPOT capacity provider.
/// ECS rejects a strategy whose providers all have a weight of zero, so a
/// strategy places tasks only in the deployments where some entry has a literal
/// weight above zero; within those, a Fargate entry places tasks through its own
/// literal base or weight above zero.
fn fargate_strategy_placement_scenarios(
    m: &SemanticModel,
    resource_id: &str,
    strategy_path: &str,
) -> Vec<HashMap<String, bool>> {
    let strategy_entries = list_item_scenarios(m, resource_id, strategy_path);
    let placing_strategy_scenarios = least_constrained_scenarios(
        strategy_entries
            .iter()
            .flat_map(|entry| {
                let weight_path = format!("{}.Weight", entry.item_path);
                strategy_entry_positive_count_scenarios(m, resource_id, &weight_path, &entry.conditions)
            })
            .collect(),
    );
    if placing_strategy_scenarios.is_empty() {
        return Vec::new();
    }
    strategy_entries
        .iter()
        .flat_map(|entry| {
            let capacity_provider_path = format!("{}.CapacityProvider", entry.item_path);
            literal_string_scenarios(m, resource_id, &capacity_provider_path)
                .into_iter()
                .filter(|provider| FARGATE_CAPACITY_PROVIDERS.contains(&provider.value.as_str()))
                .filter_map(|provider| {
                    m.merge_provably_reachable_conditions(resource_id, &entry.conditions, &provider.conditions)
                })
                .flat_map(|conditions| strategy_entry_placement_scenarios(m, resource_id, entry, conditions))
                .collect::<Vec<_>>()
        })
        .flat_map(|fargate_conditions| {
            if placing_strategy_scenarios.iter().any(|placing| scenario_assumes(&fargate_conditions, placing)) {
                return vec![fargate_conditions];
            }
            placing_strategy_scenarios
                .iter()
                .filter_map(|placing| m.merge_provably_reachable_conditions(resource_id, &fargate_conditions, placing))
                .collect()
        })
        .collect()
}

/// Whether every condition value `assumed` fixes is also fixed by `scenario`, so
/// each deployment `scenario` selects is one `assumed` selects too.
fn scenario_assumes(scenario: &HashMap<String, bool>, assumed: &HashMap<String, bool>) -> bool {
    assumed.iter().all(|(condition, value)| scenario.get(condition) == Some(value))
}

/// The scenarios that no less constrained scenario among them already selects, so
/// a deployment is not repeated under a narrower assignment.
fn least_constrained_scenarios(scenarios: Vec<HashMap<String, bool>>) -> Vec<HashMap<String, bool>> {
    scenarios
        .iter()
        .filter(|candidate| {
            !scenarios.iter().any(|other| other.len() < candidate.len() && scenario_assumes(candidate, other))
        })
        .cloned()
        .collect()
}

/// The deployments among `conditions` in which ECS places tasks on the capacity
/// provider strategy `entry` of a strategy that places tasks at all: those where
/// a literal base above zero is satisfied first and those where a literal weight
/// above zero receives the remaining tasks. A count omitted defaults to zero, and
/// a count unknown before deployment proves nothing, so neither places tasks on
/// its own.
fn strategy_entry_placement_scenarios(
    m: &SemanticModel,
    resource_id: &str,
    entry: &ListItemScenario,
    conditions: HashMap<String, bool>,
) -> Vec<HashMap<String, bool>> {
    let base_scenarios =
        strategy_entry_positive_count_scenarios(m, resource_id, &format!("{}.Base", entry.item_path), &conditions);
    let weight_scenarios =
        strategy_entry_positive_count_scenarios(m, resource_id, &format!("{}.Weight", entry.item_path), &conditions);
    base_scenarios.into_iter().chain(weight_scenarios).collect()
}

/// The deployments among `conditions` in which the capacity provider strategy
/// entry authors a literal task count (`Weight` or `Base`) above zero at `path`.
fn strategy_entry_positive_count_scenarios(
    m: &SemanticModel,
    resource_id: &str,
    path: &str,
    conditions: &HashMap<String, bool>,
) -> Vec<HashMap<String, bool>> {
    literal_scenarios_with(m, resource_id, path, coerce_to_integer)
        .into_iter()
        .filter(|count| count.value > 0)
        .filter_map(|count| m.merge_provably_reachable_conditions(resource_id, conditions, &count.conditions))
        .collect()
}

/// The deployments in which a service that sets neither a launch type nor a
/// non-empty capacity provider strategy runs in a cluster of this template whose
/// default capacity provider strategy places tasks on Fargate. A service in the
/// default cluster or in a cluster from outside the template has a default
/// strategy unknown before deployment and is not judged.
fn cluster_default_fargate_placement_scenarios<'a>(
    m: &'a SemanticModel,
    service_id: &str,
    default_fargate_scenarios_by_cluster: &BTreeMap<&'a str, Vec<HashMap<String, bool>>>,
) -> Vec<HashMap<String, bool>> {
    let unset_placement_scenarios = service_unset_placement_scenarios(m, service_id);
    if unset_placement_scenarios.is_empty() {
        return Vec::new();
    }
    let mut scenarios = Vec::new();
    for cluster in referenced_resource_scenarios(m, service_id, ECS_SERVICE_CLUSTER_PATH, ECS_CLUSTER_TYPE) {
        let service_in_cluster_scenarios: Vec<HashMap<String, bool>> = unset_placement_scenarios
            .iter()
            .filter_map(|unset| m.merge_provably_reachable_conditions(service_id, unset, &cluster.conditions))
            .collect();
        let Some(default_fargate_scenarios) = default_fargate_scenarios_by_cluster.get(cluster.value) else {
            continue;
        };
        for service_conditions in &service_in_cluster_scenarios {
            for default_conditions in default_fargate_scenarios {
                if service_conditions.is_empty() {
                    scenarios.push(default_conditions.clone());
                } else if default_conditions.is_empty() {
                    scenarios.push(service_conditions.clone());
                } else if let Some(conditions) =
                    m.merge_provably_reachable_conditions(service_id, service_conditions, default_conditions)
                {
                    scenarios.push(conditions);
                }
            }
        }
    }
    scenarios
}

/// The deployments in which the service sets no launch type and no capacity
/// provider strategy, or an empty one, and so uses its cluster's default
/// strategy. A value supplied by a parameter or intrinsic function may set
/// either, so such a deployment is left out.
fn service_unset_placement_scenarios(m: &SemanticModel, service_id: &str) -> Vec<HashMap<String, bool>> {
    let launch_type_absences = m.property_absence_scenarios(service_id, ECS_SERVICE_LAUNCH_TYPE_PROPERTY);
    if launch_type_absences.is_empty() {
        return Vec::new();
    }
    let empty_strategy_scenarios = m
        .resolve_outer_scenarios(service_id, ECS_SERVICE_CAPACITY_PROVIDER_STRATEGY_PATH)
        .into_iter()
        .filter(|(strategy, _)| match strategy {
            ResolvedValue::Concrete { value } => value.as_array().is_some_and(Vec::is_empty),
            ResolvedValue::List { items } => items.is_empty(),
            _ => false,
        })
        .map(|(_, conditions)| conditions);
    let strategy_absences: Vec<HashMap<String, bool>> = m
        .property_absence_scenarios(service_id, ECS_SERVICE_CAPACITY_PROVIDER_STRATEGY_PROPERTY)
        .into_iter()
        .chain(empty_strategy_scenarios)
        .collect();
    launch_type_absences
        .iter()
        .flat_map(|launch_type_absence| {
            strategy_absences.iter().filter_map(|strategy_absence| {
                m.merge_provably_reachable_conditions(service_id, launch_type_absence, strategy_absence)
            })
        })
        .collect()
}

/// Fargate deployments of each cluster's default strategy, computed once for
/// clusters that some service can use while its own placement is unset.
fn default_fargate_scenarios_by_cluster(m: &SemanticModel) -> BTreeMap<&str, Vec<HashMap<String, bool>>> {
    let mut default_using_clusters = BTreeSet::new();
    for service_id in m.resources_of_type(ECS_SERVICE_TYPE) {
        let unset_placement_scenarios = service_unset_placement_scenarios(m, service_id);
        if unset_placement_scenarios.is_empty() {
            continue;
        }
        for cluster in referenced_resource_scenarios(m, service_id, ECS_SERVICE_CLUSTER_PATH, ECS_CLUSTER_TYPE) {
            if unset_placement_scenarios
                .iter()
                .any(|unset| m.merge_provably_reachable_conditions(service_id, unset, &cluster.conditions).is_some())
            {
                default_using_clusters.insert(cluster.value);
            }
        }
    }
    default_using_clusters
        .into_iter()
        .map(|cluster_id| {
            let scenarios = default_strategy_sources(m, cluster_id)
                .into_iter()
                .flat_map(|source| {
                    fargate_strategy_placement_scenarios(m, source.value, ECS_DEFAULT_CAPACITY_PROVIDER_STRATEGY_PATH)
                        .into_iter()
                        .filter_map(move |placement| {
                            m.merge_provably_reachable_conditions(source.value, &placement, &source.conditions)
                        })
                })
                .collect();
            (cluster_id, scenarios)
        })
        .collect()
}

/// The resources whose `DefaultCapacityProviderStrategy` is the default strategy
/// of the cluster, with the deployments in which each applies: the cluster itself
/// where no capacity provider association can redefine it, or an association in
/// the deployments where it names the cluster, the cluster sets no default and no
/// other association can redefine it. An association that names a cluster this
/// template cannot attribute may name any cluster, so in those deployments which
/// strategy applies is unknown and there is none. When the deployments no
/// association redefines the default are too many to combine, which strategy
/// applies is unknown in all of them and the cluster has no source.
fn default_strategy_sources<'a>(m: &'a SemanticModel, cluster_id: &'a str) -> Vec<LiteralScenario<&'a str>> {
    let associations = m.resources_of_type(ECS_CLUSTER_CAPACITY_PROVIDER_ASSOCIATIONS_TYPE);
    if m.has_property(cluster_id, ECS_DEFAULT_CAPACITY_PROVIDER_STRATEGY_PROPERTY) {
        let Some(kept_scenarios) = default_kept_scenarios(m, cluster_id, cluster_id, associations.iter()) else {
            return Vec::new();
        };
        return kept_scenarios
            .into_iter()
            .map(|conditions| LiteralScenario { value: cluster_id, conditions })
            .collect();
    }
    let mut sources = Vec::new();
    for association_id in associations {
        let naming_scenarios: Vec<LiteralScenario<&str>> = association_cluster_scenarios(m, association_id)
            .into_iter()
            .filter(|named| named.value == cluster_id)
            .collect();
        if naming_scenarios.is_empty() {
            continue;
        }
        let other_associations = associations.iter().filter(|other| *other != association_id);
        let Some(kept_by_others) = default_kept_scenarios(m, association_id, cluster_id, other_associations) else {
            return Vec::new();
        };
        for named in naming_scenarios {
            sources.extend(kept_by_others.iter().filter_map(|kept| {
                m.merge_provably_reachable_conditions(association_id, &named.conditions, kept)
                    .map(|conditions| LiteralScenario { value: association_id.as_str(), conditions })
            }));
        }
    }
    sources
}

/// The in-template cluster the capacity provider association names in each
/// provably reachable deployment of the association.
fn association_cluster_scenarios<'a>(m: &'a SemanticModel, association_id: &str) -> Vec<LiteralScenario<&'a str>> {
    referenced_resource_scenarios(
        m,
        association_id,
        ECS_CLUSTER_CAPACITY_PROVIDER_ASSOCIATIONS_CLUSTER_PATH,
        ECS_CLUSTER_TYPE,
    )
}

/// The deployments of `resource_id` in which none of `associations` redefines
/// the default strategy of the cluster: each association is either not deployed
/// or names another cluster of this template. `None` when those deployments are
/// too many to combine.
fn default_kept_scenarios<'a>(
    m: &SemanticModel,
    resource_id: &str,
    cluster_id: &str,
    associations: impl Iterator<Item = &'a String>,
) -> Option<Vec<HashMap<String, bool>>> {
    let sparing_choices: Vec<Vec<HashMap<String, bool>>> =
        associations.map(|association_id| association_sparing_scenarios(m, association_id, cluster_id)).collect();
    m.provably_reachable_scenario_product(resource_id, &sparing_choices)
}

/// The deployments in which the capacity provider association leaves the default
/// strategy of the cluster alone: it names another cluster of this template, or
/// its own condition keeps it out of the deployment. An association that names
/// another cluster in every deployment it reaches spares the cluster in all of
/// them, so no condition is assumed.
fn association_sparing_scenarios(
    m: &SemanticModel,
    association_id: &str,
    cluster_id: &str,
) -> Vec<HashMap<String, bool>> {
    let always_names_another_cluster = m
        .resolve_scenarios_shared(association_id, ECS_CLUSTER_CAPACITY_PROVIDER_ASSOCIATIONS_CLUSTER_PATH)
        .iter()
        .filter(|(_, conditions)| {
            m.merge_provably_reachable_conditions(association_id, conditions, &HashMap::new()).is_some()
        })
        .all(|(cluster, _)| match cluster {
            ResolvedValue::Reference { target, .. } => {
                target != cluster_id
                    && m.resources.get(target).is_some_and(|resource| resource.resource_type == ECS_CLUSTER_TYPE)
            }
            _ => false,
        });
    if always_names_another_cluster {
        return vec![HashMap::new()];
    }
    let undeployed_scenarios = m
        .resources
        .get(association_id)
        .and_then(|association| association.condition.as_ref())
        .map(|condition| HashMap::from([(condition.clone(), false)]));
    association_cluster_scenarios(m, association_id)
        .into_iter()
        .filter(|named| named.value != cluster_id)
        .map(|named| named.conditions)
        .chain(undeployed_scenarios)
        .collect()
}

/// A service launched on Fargate runs its task definition's containers on
/// Fargate, which supports only some log drivers. Every reachable deployment
/// that runs an unsupported log driver on Fargate is reported once, however many
/// services launch the task definition there.
fn fargate_service_log_driver_diagnostics(
    m: &SemanticModel,
    supported_log_drivers: &[String],
    supported_log_driver_fix: &str,
) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    let mut reported_findings = BTreeSet::new();
    let default_fargate_scenarios_by_cluster = default_fargate_scenarios_by_cluster(m);
    for service_id in m.resources_of_type(ECS_SERVICE_TYPE) {
        let service_scenarios = fargate_service_scenarios(m, service_id, &default_fargate_scenarios_by_cluster);
        if service_scenarios.is_empty() {
            continue;
        }
        for task_definition in
            referenced_resource_scenarios(m, service_id, "Properties.TaskDefinition", ECS_TASK_DEFINITION_TYPE)
        {
            let task_definition_id = task_definition.value;
            for container in list_item_scenarios(m, task_definition_id, "Properties.ContainerDefinitions") {
                let log_driver_path = format!("{}.LogConfiguration.LogDriver", container.item_path);
                for log_driver in literal_string_scenarios(m, task_definition_id, &log_driver_path) {
                    if supported_log_drivers.contains(&log_driver.value) {
                        continue;
                    }
                    let Some(container_conditions) = m.merge_provably_reachable_conditions(
                        task_definition_id,
                        &container.conditions,
                        &log_driver.conditions,
                    ) else {
                        continue;
                    };
                    for service_conditions in &service_scenarios {
                        let Some(service_and_task_conditions) = m.merge_provably_reachable_conditions(
                            task_definition_id,
                            service_conditions,
                            &task_definition.conditions,
                        ) else {
                            continue;
                        };
                        let Some(conditions) = m.merge_provably_reachable_conditions(
                            task_definition_id,
                            &container_conditions,
                            &service_and_task_conditions,
                        ) else {
                            continue;
                        };
                        if !reported_findings.insert((
                            task_definition_id,
                            log_driver_path.clone(),
                            log_driver.value.clone(),
                            sorted_scenario_conditions(&conditions),
                        )) {
                            continue;
                        }
                        diagnostics.push(make_scenario_diagnostic(
                            "E3713",
                            &format!(
                                "Log driver '{}' is not supported for tasks that run on Fargate",
                                log_driver.value
                            ),
                            m,
                            task_definition_id,
                            &log_driver_path,
                            conditions,
                            Some(supported_log_driver_fix),
                        ));
                    }
                }
            }
        }
    }
    diagnostics
}

/// How a resource names its VPC, when two such names can be compared: a VPC
/// declared in this template, or a literal VPC ID.
#[derive(PartialEq)]
enum VpcReference<'a> {
    Declared(&'a str),
    Literal(String),
}

impl VpcReference<'_> {
    fn name(&self) -> &str {
        match self {
            VpcReference::Declared(logical_id) => logical_id,
            VpcReference::Literal(vpc_id) => vpc_id,
        }
    }
}

/// How a resource names its VPC in each reachable deployment.
fn vpc_reference_scenarios<'a>(m: &'a SemanticModel, resource_id: &str) -> Vec<LiteralScenario<VpcReference<'a>>> {
    let mut vpc_references: Vec<LiteralScenario<VpcReference<'a>>> =
        referenced_resource_scenarios(m, resource_id, VPC_ID_PATH, EC2_VPC_TYPE)
            .into_iter()
            .map(|vpc| LiteralScenario { value: VpcReference::Declared(vpc.value), conditions: vpc.conditions })
            .collect();
    vpc_references.extend(literal_scenarios_with(m, resource_id, VPC_ID_PATH, |value| {
        value.as_str().map(|vpc_id| VpcReference::Literal(vpc_id.to_string()))
    }));
    vpc_references
}

/// Whether two VPC names are provably different. A declared VPC and a literal
/// VPC ID are not compared, because nothing in the template rules out that they
/// name the same VPC.
fn vpcs_provably_differ(left: &VpcReference<'_>, right: &VpcReference<'_>) -> bool {
    std::mem::discriminant(left) == std::mem::discriminant(right) && left != right
}

/// The resources of `resource_type` referenced by each member of the list at
/// `list_path`, in each reachable deployment.
fn referenced_list_member_resources<'a>(
    m: &'a SemanticModel,
    resource_id: &str,
    list_path: &str,
    resource_type: &str,
) -> Vec<LiteralScenario<&'a str>> {
    list_item_scenarios(m, resource_id, list_path)
        .into_iter()
        .flat_map(|member| {
            referenced_resource_scenarios(m, resource_id, &member.item_path, resource_type).into_iter().filter_map(
                move |referenced| {
                    let conditions =
                        m.merge_provably_reachable_conditions(resource_id, &member.conditions, &referenced.conditions)?;
                    Some(LiteralScenario { value: referenced.value, conditions })
                },
            )
        })
        .collect()
}

/// The subnet a launch template's network interface names, in the deployments
/// that author both the interface and the subnet reference.
struct InterfaceSubnet<'a> {
    interface_path: String,
    subnet_id: &'a str,
    conditions: HashMap<String, bool>,
}

fn launch_template_interface_subnets<'a>(m: &'a SemanticModel, launch_template_id: &str) -> Vec<InterfaceSubnet<'a>> {
    list_item_scenarios(m, launch_template_id, LAUNCH_TEMPLATE_NETWORK_INTERFACES_PATH)
        .into_iter()
        .flat_map(|interface| {
            let subnet_path = format!("{}.SubnetId", interface.item_path);
            referenced_resource_scenarios(m, launch_template_id, &subnet_path, EC2_SUBNET_TYPE).into_iter().filter_map(
                move |subnet| {
                    let conditions = m.merge_provably_reachable_conditions(
                        launch_template_id,
                        &interface.conditions,
                        &subnet.conditions,
                    )?;
                    Some(InterfaceSubnet {
                        interface_path: interface.item_path.clone(),
                        subnet_id: subnet.value,
                        conditions,
                    })
                },
            )
        })
        .collect()
}

/// A security group a launch template names, with a network interface subnet
/// whose VPC it must belong to, in the deployments that name both.
struct SecurityGroupSubnetPairing<'a> {
    security_group_id: &'a str,
    subnet_id: &'a str,
    conditions: HashMap<String, bool>,
}

fn security_group_subnet_pairing<'a>(
    m: &SemanticModel,
    launch_template_id: &str,
    security_group: &LiteralScenario<&'a str>,
    subnet: &InterfaceSubnet<'a>,
) -> Option<SecurityGroupSubnetPairing<'a>> {
    let conditions =
        m.merge_provably_reachable_conditions(launch_template_id, &security_group.conditions, &subnet.conditions)?;
    Some(SecurityGroupSubnetPairing {
        security_group_id: security_group.value,
        subnet_id: subnet.subnet_id,
        conditions,
    })
}

/// Instance-level security groups apply to every network interface, so each is
/// paired with every interface's subnet; a group set on one interface applies to
/// that interface alone, so it is paired with that interface's subnet only.
fn launch_template_security_group_subnet_pairings<'a>(
    m: &'a SemanticModel,
    launch_template_id: &str,
) -> Vec<SecurityGroupSubnetPairing<'a>> {
    let interface_subnets = launch_template_interface_subnets(m, launch_template_id);
    let mut pairings = Vec::new();
    for security_group in referenced_list_member_resources(
        m,
        launch_template_id,
        LAUNCH_TEMPLATE_SECURITY_GROUP_IDS_PATH,
        EC2_SECURITY_GROUP_TYPE,
    ) {
        for subnet in &interface_subnets {
            pairings.extend(security_group_subnet_pairing(m, launch_template_id, &security_group, subnet));
        }
    }
    for subnet in &interface_subnets {
        let interface_groups_path = format!("{}.Groups", subnet.interface_path);
        for security_group in
            referenced_list_member_resources(m, launch_template_id, &interface_groups_path, EC2_SECURITY_GROUP_TYPE)
        {
            pairings.extend(security_group_subnet_pairing(m, launch_template_id, &security_group, subnet));
        }
    }
    pairings
}

/// An instance launched from the template sits in the VPC of its network
/// interface subnets, so every security group it names must belong to that VPC
/// in every reachable deployment of the template. A mismatch is reported once per
/// security group, subnet VPC, and deployment.
fn launch_template_security_group_vpc_diagnostics(m: &SemanticModel) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    let mut reported_mismatches = BTreeSet::new();
    for launch_template_id in m.resources_of_type(EC2_LAUNCH_TEMPLATE_TYPE) {
        for pairing in launch_template_security_group_subnet_pairings(m, launch_template_id) {
            let security_group_vpcs = vpc_reference_scenarios(m, pairing.security_group_id);
            for subnet_vpc in vpc_reference_scenarios(m, pairing.subnet_id) {
                for security_group_vpc in &security_group_vpcs {
                    if !vpcs_provably_differ(&security_group_vpc.value, &subnet_vpc.value) {
                        continue;
                    }
                    let Some(vpc_conditions) = m.merge_provably_reachable_conditions(
                        pairing.security_group_id,
                        &security_group_vpc.conditions,
                        &subnet_vpc.conditions,
                    ) else {
                        continue;
                    };
                    let Some(conditions) =
                        m.merge_provably_reachable_conditions(launch_template_id, &vpc_conditions, &pairing.conditions)
                    else {
                        continue;
                    };
                    let message = format!(
                        "Security group VPC '{}' does not match VPC '{}' of a subnet in the same launch template",
                        security_group_vpc.value.name(),
                        subnet_vpc.value.name()
                    );
                    let mismatch =
                        (pairing.security_group_id, message.clone(), sorted_scenario_conditions(&conditions));
                    if !reported_mismatches.insert(mismatch) {
                        continue;
                    }
                    diagnostics.push(make_scenario_diagnostic(
                        "E3714",
                        &message,
                        m,
                        pairing.security_group_id,
                        VPC_ID_PATH,
                        conditions,
                        Some("Use security groups and subnets from the same VPC"),
                    ));
                }
            }
        }
    }
    diagnostics
}

const OMNI_DASHBOARD_TYPE: &str = "AWS::CloudWatch::OmniDashboard";
const OMNI_DASHBOARD_BODY_PATH: &str = "Properties.Body";
const OMNI_DASHBOARD_PANELS_MEMBER: &str = "panels";
const OMNI_DASHBOARD_BODY_INVALID_JSON_MESSAGE: &str = "Body is not valid JSON";
const OMNI_DASHBOARD_BODY_SHAPE_MESSAGE: &str =
    "Body must be a JSON object whose only top-level member is a 'panels' array";
const OMNI_DASHBOARD_BODY_FIX: &str =
    "Set Body to a JSON object with a single top-level 'panels' array, such as {\"panels\": []}";

/// Why a dashboard body is rejected, or `None` when its top level is an object
/// holding only a `panels` array. Panel definitions are left to the service,
/// which changes them often.
fn omni_dashboard_body_message(body: &str) -> Option<&'static str> {
    let Some(top_level) = json_top_level(body) else {
        return Some(OMNI_DASHBOARD_BODY_INVALID_JSON_MESSAGE);
    };
    let panels_only = top_level.kind == JsonKind::Object
        && top_level.members.len() == 1
        && top_level.members.get(OMNI_DASHBOARD_PANELS_MEMBER) == Some(&JsonKind::Array);
    (!panels_only).then_some(OMNI_DASHBOARD_BODY_SHAPE_MESSAGE)
}

fn omni_dashboard_body_diagnostics(model: &SemanticModel) -> Vec<Diagnostic> {
    let no_conditions = HashMap::new();
    let mut diagnostics = Vec::new();
    for resource_id in model.resources_of_type(OMNI_DASHBOARD_TYPE) {
        let mut findings: BTreeSet<(&str, String, Vec<(String, bool)>)> = BTreeSet::new();
        for (body, body_conditions) in model.resolve_scenarios_json_shared(resource_id, OMNI_DASHBOARD_BODY_PATH).iter()
        {
            let Some(body) = body.as_str() else {
                continue;
            };
            // The resource's own Condition joins the scenario, so a Body that is
            // never deployed is not judged. A Body that still depends on a
            // parameter or a pseudo parameter is only known at deployment.
            let Some(conditions) =
                model.merge_provably_reachable_conditions(resource_id, &no_conditions, body_conditions)
            else {
                continue;
            };
            if model.scenario_uses_unresolved_parameter(resource_id, OMNI_DASHBOARD_BODY_PATH, &conditions)
                || model.scenario_uses_pseudo_parameter(resource_id, OMNI_DASHBOARD_BODY_PATH, &conditions)
            {
                continue;
            }
            let Some(message) = omni_dashboard_body_message(body) else {
                continue;
            };
            let source_path =
                scenario_source_path_or_effective(model, resource_id, OMNI_DASHBOARD_BODY_PATH, &conditions);
            findings.insert((message, source_path, sorted_scenario_conditions(&conditions)));
        }
        for (message, source_path, conditions) in findings {
            let mut diagnostic = make_resource_diagnostic_at_source(
                "E9024",
                message,
                model,
                resource_id,
                OMNI_DASHBOARD_BODY_PATH,
                &source_path,
                Some(OMNI_DASHBOARD_BODY_FIX),
            );
            diagnostic.condition_scenario = (!conditions.is_empty()).then(|| conditions.into_iter().collect());
            diagnostics.push(diagnostic);
        }
    }
    diagnostics
}

pub fn eval_extra_resources(ctx: &EvalContext) -> Vec<Diagnostic> {
    let mut out = Vec::new();
    let m = ctx.model;
    let input = ctx.input;

    for (name, res) in &m.resources {
        // An AWS-namespaced type absent from the compiled schema set is a
        // typo or nonexistent type - CloudFormation owns the reserved
        // `AWS::` namespace, so the embedded catalog is authoritative for
        // it. Types in any other namespace (private registry types,
        // `Custom::` resources, modules, hook-shaped names) may be
        // registered per account/region, so they are skipped entirely
        // rather than guessed at.
        if res.resource_type.starts_with("AWS::")
            && !res.resource_type.ends_with("::MODULE")
            && !ctx.cached_data.known_types.contains(&res.resource_type)
        {
            out.push(make_resource_diagnostic(
                "F3006",
                &format!("Unknown resource type '{}'", res.resource_type),
                m,
                name,
                "",
                None,
            ));
        }
    }

    for name in m.resources_of_type("AWS::ECS::TaskDefinition") {
        if let Some(serde_json::Value::Array(cdefs)) = resolve_concrete(m, name, "Properties.ContainerDefinitions")
            && cdefs.len() > 1
            && cdefs.iter().all(|c| c.get("Essential").and_then(|e| e.as_bool()) == Some(false))
        {
            out.push(make_resource_diagnostic(
                "E3042",
                "At least one container definition must have Essential set to true",
                m,
                name,
                "",
                None,
            ));
        }
    }

    for name in m.resources_of_type("AWS::IAM::Policy") {
        push_identity_policy_findings(&mut out, m, name, "Properties.PolicyDocument");
    }
    let single_document_types = [
        ("AWS::IAM::ManagedPolicy", "Properties.PolicyDocument"),
        ("AWS::IAM::UserPolicy", "Properties.PolicyDocument"),
        ("AWS::IAM::RolePolicy", "Properties.PolicyDocument"),
        ("AWS::IAM::GroupPolicy", "Properties.PolicyDocument"),
        ("AWS::SSO::PermissionSet", "Properties.InlinePolicy"),
    ];
    for (resource_type, document_path) in single_document_types {
        for name in m.resources_of_type(resource_type) {
            push_identity_policy_findings(&mut out, m, name, document_path);
        }
    }
    for resource_type in ["AWS::IAM::Role", "AWS::IAM::User", "AWS::IAM::Group"] {
        for name in m.resources_of_type(resource_type) {
            for document_path in inline_identity_policy_document_paths(m, name, "Properties.Policies") {
                push_identity_policy_findings(&mut out, m, name, &document_path);
            }
        }
    }

    for name in m.resources_of_type("AWS::ECS::Service") {
        if resolve_concrete(m, name, "Properties.LaunchType").as_ref().and_then(|v| v.as_str()) == Some("FARGATE")
            && resolve_concrete(m, name, "Properties.SchedulingStrategy").as_ref().and_then(|v| v.as_str())
                == Some("DAEMON")
        {
            out.push(make_resource_diagnostic(
                "E3044",
                "Fargate launch type does not support DAEMON scheduling strategy",
                m,
                name,
                "Properties.SchedulingStrategy",
                Some("Use REPLICA scheduling strategy with Fargate"),
            ));
        }
    }

    for name in m.resources_of_type("AWS::EC2::SecurityGroup") {
        // Raw properties are used so that rule arrays containing dynamic Refs
        // (which concrete resolution skips) still have their scalar ports read.
        let Some(properties) = input
            .get(FIELD_RESOURCES)
            .and_then(|resources| resources.get(name.as_str()))
            .and_then(|r| r.get(FIELD_PROPERTIES))
        else {
            continue;
        };
        for direction in ["SecurityGroupIngress", "SecurityGroupEgress"] {
            let Some(rules) = properties.get(direction).and_then(|s| s.as_array()) else {
                continue;
            };
            for (idx, rule) in rules.iter().enumerate() {
                if let Some((from_port, to_port)) =
                    sg_inverted_port_range(rule.get("IpProtocol"), rule.get("FromPort"), rule.get("ToPort"))
                {
                    out.push(make_resource_diagnostic(
                        "E9002",
                        &sg_inverted_port_range_message(from_port, to_port),
                        m,
                        name,
                        &format!("Properties.{}.{}", direction, idx),
                        Some(SG_INVERTED_PORT_RANGE_FIX),
                    ));
                }
            }
        }
    }

    for resource_type in S3_LIFECYCLE_OBJECT_SIZE_RESOURCE_TYPES {
        for name in m.resources_of_type(resource_type) {
            let Some(lifecycle_rules) = input
                .get(FIELD_RESOURCES)
                .and_then(|resources| resources.get(name.as_str()))
                .and_then(|r| r.get(FIELD_PROPERTIES))
                .and_then(|properties| properties.get("LifecycleConfiguration"))
                .and_then(|configuration| configuration.get("Rules"))
                .and_then(|rules| rules.as_array())
            else {
                continue;
            };
            for (idx, lifecycle_rule) in lifecycle_rules.iter().enumerate() {
                let greater_than_path =
                    format!("Properties.LifecycleConfiguration.Rules.{}.ObjectSizeGreaterThan", idx);
                let less_than_path = format!("Properties.LifecycleConfiguration.Rules.{}.ObjectSizeLessThan", idx);
                if !s3_lifecycle_object_size_is_literal(m, name, &greater_than_path)
                    || !s3_lifecycle_object_size_is_literal(m, name, &less_than_path)
                {
                    continue;
                }
                if let Some((greater_than, less_than)) = s3_lifecycle_empty_object_size_range(
                    lifecycle_rule.get("ObjectSizeGreaterThan"),
                    lifecycle_rule.get("ObjectSizeLessThan"),
                ) {
                    out.push(make_resource_diagnostic(
                        "E9015",
                        &s3_lifecycle_empty_object_size_range_message(greater_than, less_than),
                        m,
                        name,
                        &less_than_path,
                        Some(S3_LIFECYCLE_EMPTY_OBJECT_SIZE_RANGE_FIX),
                    ));
                }
            }
        }
    }

    let s3_lifecycle_duplicate_storage_class_active = ctx.builtin_rule_active("E9021");
    let s3_lifecycle_duplicate_tag_key_active = ctx.builtin_rule_active("E9022");
    let s3_lifecycle_duplicate_rule_id_active = ctx.builtin_rule_active("E9023");

    // Both general-purpose and directory buckets reject lifecycle configurations
    // that reuse a rule Id, including disabled rules.
    if s3_lifecycle_duplicate_rule_id_active {
        let no_conditions = HashMap::new();
        for resource_type in ["AWS::S3::Bucket", "AWS::S3Express::DirectoryBucket"] {
            for name in m.resources_of_type(resource_type) {
                let candidates = s3_lifecycle_duplicate_candidates(
                    m,
                    name,
                    S3_LIFECYCLE_RULES_PATH,
                    "Id",
                    &no_conditions,
                    s3_lifecycle_exact_value,
                );
                push_s3_lifecycle_duplicate_diagnostics(
                    &mut out,
                    m,
                    name,
                    candidates,
                    "E9023",
                    "Lifecycle rule Id appears more than once in this lifecycle configuration",
                    S3_LIFECYCLE_DUPLICATE_RULE_ID_FIX,
                );
            }
        }
    }

    // Transition classes and tag filters apply only to general-purpose buckets;
    // S3 validates their duplicate constraints even on disabled rules.
    if s3_lifecycle_duplicate_storage_class_active || s3_lifecycle_duplicate_tag_key_active {
        for name in m.resources_of_type("AWS::S3::Bucket") {
            let rule_members = m.resolve_list_member_scenarios_shared(name, S3_LIFECYCLE_RULES_PATH);
            for rule_member in rule_members.iter() {
                let rule_path = format!("{S3_LIFECYCLE_RULES_PATH}.{}", rule_member.index);

                if s3_lifecycle_duplicate_storage_class_active {
                    for transitions_property in [S3_CURRENT_TRANSITIONS, S3_NONCURRENT_TRANSITIONS] {
                        if resolved_value_at_path(&rule_member.value, transitions_property).is_none() {
                            continue;
                        }
                        let transitions_path = format!("{rule_path}.{transitions_property}");
                        let candidates = s3_lifecycle_duplicate_candidates(
                            m,
                            name,
                            &transitions_path,
                            "StorageClass",
                            &rule_member.conditions,
                            s3_lifecycle_canonical_storage_class,
                        );
                        push_s3_lifecycle_duplicate_diagnostics(
                            &mut out,
                            m,
                            name,
                            candidates,
                            "E9021",
                            &format!(
                                "StorageClass appears more than once in the {transitions_property} of lifecycle rule {}",
                                rule_member.index
                            ),
                            S3_LIFECYCLE_DUPLICATE_STORAGE_CLASS_FIX,
                        );
                    }
                }

                if s3_lifecycle_duplicate_tag_key_active {
                    if resolved_value_at_path(&rule_member.value, "TagFilters").is_none() {
                        continue;
                    }
                    let tag_filters_path = format!("{rule_path}.TagFilters");
                    let candidates = s3_lifecycle_duplicate_candidates(
                        m,
                        name,
                        &tag_filters_path,
                        "Key",
                        &rule_member.conditions,
                        s3_lifecycle_exact_value,
                    );
                    push_s3_lifecycle_duplicate_diagnostics(
                        &mut out,
                        m,
                        name,
                        candidates,
                        "E9022",
                        &format!("Tag filter key appears more than once in lifecycle rule {}", rule_member.index),
                        S3_LIFECYCLE_DUPLICATE_TAG_KEY_FIX,
                    );
                }
            }
        }
    }

    let s3_lifecycle_active_rules = S3LifecycleRuleActivity {
        order: ctx.builtin_rule_active("E9016"),
        minimum_duration: ctx.builtin_rule_active("E9017"),
    };
    if s3_lifecycle_active_rules.order || s3_lifecycle_active_rules.minimum_duration {
        for name in m.resources_of_type("AWS::S3::Bucket") {
            let rule_members = m.resolve_list_member_scenarios_shared(name, S3_LIFECYCLE_RULES_PATH);
            for transitions_property in [S3_CURRENT_TRANSITIONS, S3_NONCURRENT_TRANSITIONS] {
                let mut day_transition_groups: BTreeMap<S3LifecycleTransitionListKey, Vec<S3LifecycleDayTransition>> =
                    BTreeMap::new();
                let mut date_transition_groups: BTreeMap<S3LifecycleTransitionListKey, Vec<S3LifecycleDateTransition>> =
                    BTreeMap::new();
                for rule_member in rule_members.iter() {
                    let transition_scenarios = s3_lifecycle_transition_scenarios(
                        m,
                        name,
                        rule_member.index,
                        &rule_member.conditions,
                        transitions_property,
                    );
                    for transition in s3_lifecycle_day_transitions(m, name, &transition_scenarios) {
                        let key = (rule_member.index, rule_member.container_scenario, transition.container_scenario);
                        day_transition_groups.entry(key).or_default().push(transition);
                    }
                    if s3_lifecycle_active_rules.order && transitions_property == S3_CURRENT_TRANSITIONS {
                        for transition in s3_lifecycle_date_transitions(m, name, &transition_scenarios) {
                            let key =
                                (rule_member.index, rule_member.container_scenario, transition.container_scenario);
                            date_transition_groups.entry(key).or_default().push(transition);
                        }
                    }
                }
                for group in day_transition_groups.values() {
                    let transitions_by_rank = s3_lifecycle_transitions_by_rank(group, |transition| transition.rank);
                    let pair_count = s3_lifecycle_cross_rank_pair_count(&transitions_by_rank);
                    if m.transition_pair_comparisons_within_budget(pair_count) {
                        push_s3_lifecycle_day_transition_diagnostics(
                            &mut out,
                            m,
                            name,
                            &transitions_by_rank,
                            s3_lifecycle_active_rules,
                        );
                    }
                }
                for group in date_transition_groups.values() {
                    let transitions_by_rank = s3_lifecycle_transitions_by_rank(group, |transition| transition.rank);
                    let pair_count = s3_lifecycle_cross_rank_pair_count(&transitions_by_rank);
                    if m.transition_pair_comparisons_within_budget(pair_count) {
                        push_s3_lifecycle_date_transition_diagnostics(&mut out, m, name, &transitions_by_rank);
                    }
                }
            }
        }
    }

    for name in m.resources_of_type("AWS::S3::StorageLensGroup") {
        let Some(filter) = input
            .get(FIELD_RESOURCES)
            .and_then(|resources| resources.get(name.as_str()))
            .and_then(|r| r.get(FIELD_PROPERTIES))
            .and_then(|properties| properties.get("Filter"))
        else {
            continue;
        };
        // A range is empty wherever it appears: directly in the filter or inside
        // its And/Or combination.
        let scopes = [
            ("Properties.Filter".to_string(), Some(filter)),
            ("Properties.Filter.And".to_string(), filter.get("And")),
            ("Properties.Filter.Or".to_string(), filter.get("Or")),
        ];
        for (scope_path, scope) in scopes {
            let Some(scope) = scope.filter(|scope| scope.is_object()) else {
                continue;
            };
            for (match_name, greater_than_name, less_than_name) in S3_STORAGE_LENS_GROUP_RANGES {
                let Some(range) = scope.get(match_name).filter(|range| range.is_object()) else {
                    continue;
                };
                let greater_than_path = format!("{}.{}.{}", scope_path, match_name, greater_than_name);
                let less_than_path = format!("{}.{}.{}", scope_path, match_name, less_than_name);
                // A bound supplied by a parameter or another intrinsic is only known
                // at deployment, so its default is not folded into the comparison.
                if !s3_property_is_literal(m, name, &greater_than_path)
                    || !s3_property_is_literal(m, name, &less_than_path)
                {
                    continue;
                }
                let (Some(greater_than), Some(less_than)) = (
                    range.get(greater_than_name).and_then(coerce_to_integer),
                    range.get(less_than_name).and_then(coerce_to_integer),
                ) else {
                    continue;
                };
                if greater_than >= less_than {
                    out.push(make_resource_diagnostic(
                        "E9018",
                        &format!(
                            "{} {} must be greater than {} {}",
                            less_than_name, less_than, greater_than_name, greater_than
                        ),
                        m,
                        name,
                        &less_than_path,
                        Some(&format!("Set {} to a value greater than {}", less_than_name, greater_than_name)),
                    ));
                }
            }
        }
    }

    for name in m.resources_of_type("AWS::S3::Bucket") {
        let Some(properties) = input
            .get(FIELD_RESOURCES)
            .and_then(|resources| resources.get(name.as_str()))
            .and_then(|r| r.get(FIELD_PROPERTIES))
        else {
            continue;
        };
        // Intelligent-Tiering moves objects to the Archive Access tier before the
        // Deep Archive Access tier, so the deep archive day count must be greater.
        let configs = properties.get("IntelligentTieringConfigurations").and_then(|configs| configs.as_array());
        for (config_idx, config) in configs.into_iter().flatten().enumerate() {
            let Some(tierings) = config.get("Tierings").and_then(|tierings| tierings.as_array()) else {
                continue;
            };
            let literal_days = |access_tier: &str| -> Vec<(i64, String)> {
                tierings
                    .iter()
                    .enumerate()
                    .filter(|(_, tiering)| {
                        tiering.get("AccessTier").and_then(|tier| tier.as_str()) == Some(access_tier)
                    })
                    .filter_map(|(tiering_idx, tiering)| {
                        let days_path = format!(
                            "Properties.IntelligentTieringConfigurations.{}.Tierings.{}.Days",
                            config_idx, tiering_idx
                        );
                        if !s3_property_is_literal(m, name, &days_path) {
                            return None;
                        }
                        let days = tiering.get("Days").and_then(coerce_to_integer)?;
                        Some((days, days_path))
                    })
                    .collect()
            };
            let archive_tiers = literal_days("ARCHIVE_ACCESS");
            for (deep_archive_days, deep_archive_path) in literal_days("DEEP_ARCHIVE_ACCESS") {
                for (archive_days, _) in &archive_tiers {
                    if deep_archive_days <= *archive_days {
                        out.push(make_resource_diagnostic(
                            "E9019",
                            &format!(
                                "DEEP_ARCHIVE_ACCESS Days {} must be greater than ARCHIVE_ACCESS Days {}",
                                deep_archive_days, archive_days
                            ),
                            m,
                            name,
                            &deep_archive_path,
                            Some("Set DEEP_ARCHIVE_ACCESS Days to a value greater than ARCHIVE_ACCESS Days"),
                        ));
                    }
                }
            }
        }
        // S3 replicates only into a bucket with versioning enabled; a destination
        // in the same template shows that through its authored configuration.
        let rules = properties
            .get("ReplicationConfiguration")
            .and_then(|configuration| configuration.get("Rules"))
            .and_then(|rules| rules.as_array());
        for (rule_idx, rule) in rules.into_iter().flatten().enumerate() {
            if !rule.is_object() {
                continue;
            }
            let bucket_path = format!("Properties.ReplicationConfiguration.Rules.{}.Destination.Bucket", rule_idx);
            let bucket = rule.get("Destination").and_then(|destination| destination.get("Bucket"));
            let Some(destination) = m
                .follow_ref(name, &bucket_path)
                .or_else(|| bucket.and_then(|bucket| s3_replication_destination_in_arn(m, name, &bucket_path, bucket)))
            else {
                continue;
            };
            if m.resources.get(destination).map(|res| res.resource_type.as_str()) != Some("AWS::S3::Bucket") {
                continue;
            }
            let Some(reason) = input
                .get(FIELD_RESOURCES)
                .and_then(|resources| resources.get(destination))
                .and_then(|r| r.get(FIELD_PROPERTIES))
                .and_then(s3_bucket_versioning_not_enabled)
            else {
                continue;
            };
            out.push(make_resource_diagnostic(
                "E9020",
                &format!(
                    "Replication destination bucket '{}' {}; S3 replicates only into a bucket with versioning enabled",
                    destination, reason
                ),
                m,
                name,
                &bucket_path,
                Some(&format!("Set VersioningConfiguration.Status to Enabled on '{}'", destination)),
            ));
        }
    }

    for rule_type in ["AWS::EC2::SecurityGroupIngress", "AWS::EC2::SecurityGroupEgress"] {
        for name in m.resources_of_type(rule_type) {
            let protocol = resolve_concrete(m, name, "Properties.IpProtocol");
            let from_port = resolve_concrete(m, name, "Properties.FromPort");
            let to_port = resolve_concrete(m, name, "Properties.ToPort");
            if let Some((from_port, to_port)) =
                sg_inverted_port_range(protocol.as_ref(), from_port.as_ref(), to_port.as_ref())
            {
                out.push(make_resource_diagnostic(
                    "E9002",
                    &sg_inverted_port_range_message(from_port, to_port),
                    m,
                    name,
                    "Properties.FromPort",
                    Some(SG_INVERTED_PORT_RANGE_FIX),
                ));
            }
        }
    }

    {
        // Inline SecurityGroup ingress/egress rules - access raw properties
        // to handle arrays containing dynamic Refs that resolve_concrete skips
        for name in m.resources_of_type("AWS::EC2::SecurityGroup") {
            let Some(res) = m.resources.get(name.as_str()) else {
                continue;
            };
            for direction in &["SecurityGroupIngress", "SecurityGroupEgress"] {
                let Some(rv) = res.properties.get(*direction) else {
                    continue;
                };
                let items: Vec<serde_json::Value> = match rv {
                    ResolvedValue::Concrete { value: v } => match v.as_array() {
                        Some(a) => a.clone(),
                        None => continue,
                    },
                    ResolvedValue::List { items } => items.iter().map(resolved_to_json_best_effort).collect(),
                    _ => continue,
                };
                for (idx, rule) in items.iter().enumerate() {
                    let proto = rule.get("IpProtocol");
                    let has_port = rule.get("FromPort").is_some() || rule.get("ToPort").is_some();
                    let val = proto.map(|p| p.to_string()).unwrap_or_default();
                    let val_display = val.trim_matches('"');
                    if sg_protocol_requires_ports(proto) && !has_port {
                        out.push(make_resource_diagnostic(
                            "E3687",
                            &format!(
                                "['FromPort', 'ToPort'] are required properties when using 'IpProtocol' value {}",
                                val_display
                            ),
                            m,
                            name,
                            &format!("Properties.{}.{}", direction, idx),
                            None,
                        ));
                    }
                    if sg_protocol_ignores_ports(proto) && has_port {
                        out.push(make_resource_diagnostic(
                            "W3687",
                            &format!(
                                "['FromPort', 'ToPort'] are ignored when using 'IpProtocol' value '{}'",
                                val_display
                            ),
                            m,
                            name,
                            &format!("Properties.{}.{}.FromPort", direction, idx),
                            None,
                        ));
                    }
                }
            }
        }

        // Standalone SecurityGroupIngress/SecurityGroupEgress resources
        for rtype in &["AWS::EC2::SecurityGroupIngress", "AWS::EC2::SecurityGroupEgress"] {
            for name in m.resources_of_type(rtype) {
                let proto = resolve_concrete(m, name, "Properties.IpProtocol");
                let has_port = m.has_property(name, "Properties.FromPort") || m.has_property(name, "Properties.ToPort");
                let val = proto.as_ref().map(|p| p.to_string()).unwrap_or_default();
                let val_display = val.trim_matches('"');
                if sg_protocol_requires_ports(proto.as_ref()) && !has_port {
                    out.push(make_resource_diagnostic(
                        "E3687",
                        &format!(
                            "['FromPort', 'ToPort'] are required properties when using 'IpProtocol' value {}",
                            val_display
                        ),
                        m,
                        name,
                        KEY_PROPERTIES,
                        None,
                    ));
                }
                if sg_protocol_ignores_ports(proto.as_ref()) && has_port {
                    out.push(make_resource_diagnostic(
                        "W3687",
                        &format!("['FromPort', 'ToPort'] are ignored when using 'IpProtocol' value '{}'", val_display),
                        m,
                        name,
                        "Properties.FromPort",
                        None,
                    ));
                }
            }
        }
    }

    for name in m.resources_of_type("AWS::ECS::TaskDefinition") {
        if resolve_concrete(m, name, "Properties.NetworkMode").as_ref().and_then(|v| v.as_str()) == Some("awsvpc")
            && let Some(serde_json::Value::Array(cdefs)) = resolve_concrete(m, name, "Properties.ContainerDefinitions")
        {
            for (ci, cdef) in cdefs.iter().enumerate() {
                if let Some(pms) = cdef.get("PortMappings").and_then(|p| p.as_array()) {
                    for (pi, pm) in pms.iter().enumerate() {
                        let hp = pm.get("HostPort").and_then(coerce_port_to_string);
                        let cp = pm.get("ContainerPort").and_then(coerce_port_to_string);
                        if let (Some(h), Some(c)) = (hp, cp)
                            && h != c
                        {
                            out.push(make_resource_diagnostic(
                                "E3053",
                                &format!("HostPort {} must equal ContainerPort {} when NetworkMode is awsvpc", h, c),
                                m,
                                name,
                                &format!("Properties.ContainerDefinitions[{}].PortMappings[{}].HostPort", ci, pi),
                                Some("Set HostPort equal to ContainerPort or remove HostPort"),
                            ));
                        }
                    }
                }
            }
        }
    }

    for name in m.resources_of_type("AWS::DynamoDB::Table") {
        let analysis = analyze_dynamodb_table_scenarios(m, name);
        for mismatch in &analysis.attribute_mismatches {
            let mut parts = Vec::new();
            if !mismatch.missing.is_empty() {
                parts.push(format!("missing definitions: [{}]", mismatch.missing.join(", ")));
            }
            if !mismatch.unused.is_empty() {
                parts.push(format!("unused definitions: [{}]", mismatch.unused.join(", ")));
            }
            let message = format!("AttributeDefinitions does not match KeySchema attributes. {}", parts.join("; "));
            out.push(make_resource_diagnostic("E3039", &message, m, name, KEY_PROPERTIES, None));
        }
        if analysis.explicit_provisioned_missing_throughput {
            out.push(make_resource_diagnostic(
                "E3639",
                "ProvisionedThroughput is required when BillingMode is 'PROVISIONED'",
                m,
                name,
                "Properties.ProvisionedThroughput",
                Some("Add ProvisionedThroughput or set BillingMode to 'PAY_PER_REQUEST'"),
            ));
        }
        if analysis.default_provisioned_missing_throughput {
            out.push(make_resource_diagnostic(
                "E3639",
                "ProvisionedThroughput is required when BillingMode defaults to 'PROVISIONED'",
                m,
                name,
                "Properties.ProvisionedThroughput",
                Some("Add ProvisionedThroughput or set BillingMode to 'PAY_PER_REQUEST'"),
            ));
        }
    }

    for name in m.resources_of_type("AWS::CloudFront::Distribution") {
        if let Some(dist) = resolve_concrete(m, name, "Properties.DistributionConfig") {
            // A TargetOriginId is valid if it matches the Id of any Origin or any
            // OriginGroup item. Only the DefaultCacheBehavior is validated.
            let mut origin_ids: HashSet<&str> = dist
                .get("Origins")
                .and_then(|o| o.as_array())
                .map(|arr| arr.iter().filter_map(|o| o.get("Id").and_then(|i| i.as_str())).collect())
                .unwrap_or_default();
            if let Some(items) = dist.get("OriginGroups").and_then(|g| g.get("Items")).and_then(|i| i.as_array()) {
                origin_ids.extend(items.iter().filter_map(|g| g.get("Id").and_then(|i| i.as_str())));
            }
            if let Some(target) =
                dist.get("DefaultCacheBehavior").and_then(|d| d.get("TargetOriginId")).and_then(|t| t.as_str())
                && !origin_ids.contains(target)
            {
                out.push(make_resource_diagnostic(
                    "E3057",
                    &format!("TargetOriginId '{}' does not match any Origin Id in the distribution", target),
                    m,
                    name,
                    "Properties.DistributionConfig.DefaultCacheBehavior.TargetOriginId",
                    Some("Set TargetOriginId to match one of the Origin Ids defined in Origins"),
                ));
            }
        }
    }

    for rpp in &ctx.cached_data.rule_tables.resource_policy_paths {
        let path = full_property_path(rpp);
        for name in m.resources_of_type(&rpp.resource_type) {
            if let Some(doc) = resolve_concrete(m, name, &path)
                && doc.is_object()
                && doc.get("Statement").is_none()
            {
                out.push(make_resource_diagnostic(
                    "E3512",
                    "Resource-based policy must have a Statement property",
                    m,
                    name,
                    &path,
                    Some("Add a Statement array to the policy document"),
                ));
            }
        }
    }

    for name in m.resources_of_type("AWS::IAM::Role") {
        if let Some(doc) = resolve_concrete(m, name, "Properties.AssumeRolePolicyDocument") {
            if doc.is_object() && doc.get("Statement").is_none() {
                out.push(make_resource_diagnostic(
                    "E3530",
                    "'Statement' is a required property",
                    m,
                    name,
                    "Properties.AssumeRolePolicyDocument",
                    Some("Add a Statement array to the AssumeRolePolicyDocument"),
                ));
            }
            if let Some(stmts) = doc.get("Statement").and_then(|s| s.as_array()) {
                for (idx, stmt) in stmts.iter().enumerate() {
                    if !stmt.is_object() {
                        continue;
                    }
                    let path = format!("Properties.AssumeRolePolicyDocument.Statement.{}", idx);
                    if stmt.get("Effect").is_none() {
                        out.push(make_resource_diagnostic(
                            "E3530",
                            "'Effect' is a required property in trust policy statement",
                            m,
                            name,
                            &path,
                            Some("Add Effect (Allow or Deny) to the statement"),
                        ));
                    }
                    if stmt.get("Principal").is_none() {
                        out.push(make_resource_diagnostic(
                            "E3530",
                            "'Principal' is a required property in trust policy statement",
                            m,
                            name,
                            &path,
                            Some("Add Principal to the statement"),
                        ));
                    }
                    if stmt.get("Action").is_none() && stmt.get("NotAction").is_none() {
                        out.push(make_resource_diagnostic(
                            "E3530",
                            "'Action' or 'NotAction' is a required property in trust policy statement",
                            m,
                            name,
                            &path,
                            Some("Add Action or NotAction to the statement"),
                        ));
                    }
                }
            }
        }
    }

    for name in m.resources_of_type("AWS::ECR::Repository") {
        if let Some(doc) = resolve_concrete(m, name, "Properties.RepositoryPolicyText")
            && doc.is_object()
            && doc.get("Statement").is_none()
        {
            out.push(make_resource_diagnostic(
                "E3513",
                "ECR repository policy must have a Statement property",
                m,
                name,
                "Properties.RepositoryPolicyText",
                Some("Add a Statement array to the RepositoryPolicyText"),
            ));
        }
    }

    let policy_doc_types: &[(&str, &str)] = &[
        ("AWS::S3::BucketPolicy", "Properties.PolicyDocument.Version"),
        ("AWS::SNS::TopicPolicy", "Properties.PolicyDocument.Version"),
        ("AWS::SQS::QueuePolicy", "Properties.PolicyDocument.Version"),
        ("AWS::KMS::Key", "Properties.KeyPolicy.Version"),
        ("AWS::IAM::Role", "Properties.AssumeRolePolicyDocument.Version"),
        ("AWS::IAM::Policy", "Properties.PolicyDocument.Version"),
        ("AWS::IAM::ManagedPolicy", "Properties.PolicyDocument.Version"),
    ];
    for (rtype, path) in policy_doc_types {
        for name in m.resources_of_type(rtype) {
            let scenarios = m.resolve_scenarios_json(name, path);
            for (val, _conds) in &scenarios {
                // Only the older-but-valid policy version is worth a portability
                // warning (suggesting an upgrade). Any other string is either the
                // current version or an invalid value; invalid enum values are a
                // schema error, not this best-practice warning, so they are left
                // to the policy-document schema check.
                if val.as_str() == Some("2008-10-17") {
                    out.push(make_resource_diagnostic(
                        "W2511",
                        "IAM Policy Version should be updated to '2012-10-17'",
                        m,
                        name,
                        path,
                        Some("Update the policy document Version to '2012-10-17'"),
                    ));
                    break;
                }
            }
        }
    }

    for name in m.resources_of_type("AWS::CodeBuild::Project") {
        if resolve_concrete(m, name, "Properties.Source.Type").as_ref().and_then(|v| v.as_str()) == Some("S3")
            && let Some(serde_json::Value::String(loc)) = resolve_concrete(m, name, "Properties.Source.Location")
            && !loc.contains('/')
        {
            out.push(make_resource_diagnostic(
                "E3636",
                &format!("CodeBuild S3 source location '{}' must be in 'bucket/key' format", loc),
                m,
                name,
                "Properties.Source.Location",
                Some("Use format: my-bucket/path/to/source.zip"),
            ));
        }
    }

    for name in m.resources_of_type("AWS::CodePipeline::Pipeline") {
        if let Some(serde_json::Value::Array(stages)) = resolve_concrete(m, name, "Properties.Stages")
            && let Some(first) = stages.first()
        {
            let has_source = first
                .get("Actions")
                .and_then(|a| a.as_array())
                .map(|actions| {
                    actions.iter().any(|a| {
                        a.get("ActionTypeId").and_then(|at| at.get("Category")).and_then(|c| c.as_str())
                            == Some("Source")
                    })
                })
                .unwrap_or(false);
            if !has_source {
                out.push(make_resource_diagnostic(
                    "E3700",
                    "First stage of a pipeline must contain at least one Source action",
                    m,
                    name,
                    "Properties.Stages[0]",
                    Some("Add an action with ActionTypeId.Category=Source to the first stage"),
                ));
            }
        }
    }

    for name in m.resources_of_type("AWS::Lambda::Function") {
        if let Some(serde_json::Value::Object(code)) = resolve_concrete(m, name, "Properties.Code")
            && code.contains_key("ZipFile")
            && let Some(serde_json::Value::String(rt)) = resolve_concrete(m, name, "Properties.Runtime")
            && !rt.starts_with("nodejs")
            && !rt.starts_with("python")
        {
            out.push(make_resource_diagnostic(
                "E3677",
                &format!("Runtime '{}' is not supported with Code.ZipFile - use nodejs or python", rt),
                m,
                name,
                "",
                None,
            ));
        }
    }

    for name in m.resources_of_type("AWS::SQS::Queue") {
        if let Some(serde_json::Value::Bool(true)) = resolve_concrete(m, name, "Properties.FifoQueue")
            && let Some(serde_json::Value::String(qname)) = resolve_concrete(m, name, "Properties.QueueName")
            && !qname.ends_with(".fifo")
        {
            out.push(make_resource_diagnostic(
                "E3501",
                &format!("FIFO queue name '{}' must end with '.fifo'", qname),
                m,
                name,
                "Properties.QueueName",
                Some("Append .fifo to the queue name"),
            ));
        }
    }

    if let Some(resources) = input.get(FIELD_RESOURCES).and_then(|r| r.as_object()) {
        for name in m.resources_of_type("AWS::SQS::Queue") {
            let is_fifo =
                resolve_concrete(m, name, "Properties.FifoQueue").as_ref().and_then(|v| v.as_bool()).unwrap_or(false);
            if let Some(edges) =
                resources.get(name.as_str()).and_then(|r| r.get(FIELD_OUTGOING_REFS)).and_then(|r| r.as_array())
            {
                for edge in edges {
                    let sp = edge.get(FIELD_SOURCE_PATH).and_then(|p| p.as_str()).unwrap_or("");
                    if !sp.contains("RedrivePolicy.deadLetterTargetArn") {
                        continue;
                    }
                    let target = match edge.get(FIELD_TARGET).and_then(|t| t.as_str()) {
                        Some(t) => t,
                        None => continue,
                    };
                    let dlq_res = match m.resources.get(target) {
                        Some(r) => r,
                        None => continue,
                    };
                    if dlq_res.resource_type != "AWS::SQS::Queue" {
                        continue;
                    }
                    let dlq_fifo = resolve_concrete(m, target, "Properties.FifoQueue")
                        .as_ref()
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    if is_fifo != dlq_fifo {
                        let src_type = if is_fifo { "FIFO" } else { "standard" };
                        let dlq_type = if dlq_fifo { "FIFO" } else { "standard" };
                        out.push(make_resource_diagnostic(
                            "E3502",
                            &format!(
                                "Source queue type '{}' does not match destination queue type '{}'",
                                src_type, dlq_type
                            ),
                            m,
                            name,
                            "Properties.RedrivePolicy",
                            None,
                        ));
                    }
                }
            }
        }
    }

    for finding in duplicate_subnet_associations(m) {
        out.push(make_resource_diagnostic(
            "E3022",
            &finding.message,
            m,
            &finding.resource_id,
            "Properties.SubnetId",
            Some("Associate each subnet with exactly one route table"),
        ));
    }

    let creation_policy_types = [
        "AWS::AppStream::Fleet",
        "AWS::AutoScaling::AutoScalingGroup",
        "AWS::CloudFormation::WaitCondition",
        "AWS::EC2::Instance",
    ];
    let creation_policy_fix =
        format!("Remove CreationPolicy or change resource type to one of: {}", creation_policy_types.join(", "));
    let update_policy_types = &ctx.cached_data.rule_tables.update_policy_resource_types;
    let mut update_policy_types_for_message = update_policy_types.clone();
    update_policy_types_for_message.sort();
    let update_policy_fix = format!(
        "Remove UpdatePolicy or change resource type to one of: {}",
        update_policy_types_for_message.join(", ")
    );
    if let Some(resources) = input.get(FIELD_RESOURCES).and_then(|r| r.as_object()) {
        for (name, res) in resources {
            let creation_policy_status = m.lifecycle_attribute_status(name, KEY_CREATION_POLICY);
            if creation_policy_status.may_be_present {
                let rtype = res.get(FIELD_RESOURCE_TYPE).and_then(|t| t.as_str()).unwrap_or("");
                if !creation_policy_types.contains(&rtype) {
                    out.push(make_resource_diagnostic(
                        "E3055",
                        &format!("CreationPolicy is not supported on resource type '{}'", rtype),
                        m,
                        name,
                        KEY_CREATION_POLICY,
                        Some(&creation_policy_fix),
                    ));
                }
            }
            let update_policy_status = m.lifecycle_attribute_status(name, KEY_UPDATE_POLICY);
            if update_policy_status.may_be_present {
                let rtype = res.get(FIELD_RESOURCE_TYPE).and_then(|t| t.as_str()).unwrap_or("");
                if !update_policy_types.iter().any(|t| t == rtype) {
                    out.push(make_resource_diagnostic(
                        "E3016",
                        &format!("UpdatePolicy is not supported on resource type '{}'", rtype),
                        m,
                        name,
                        KEY_UPDATE_POLICY,
                        Some(&update_policy_fix),
                    ));
                } else if let Some(invalid_value) = update_policy_status.invalid_value.as_deref() {
                    out.push(make_resource_diagnostic(
                        "E3016",
                        &format!("{} is not of type 'object'", invalid_value),
                        m,
                        name,
                        KEY_UPDATE_POLICY,
                        None,
                    ));
                }
            }
        }
    }

    for name in m.resources_of_type("AWS::S3::Bucket") {
        if m.resources.get(name.as_str()).map(|r| r.properties.contains_key("AccessControl")).unwrap_or(false) {
            out.push(make_resource_diagnostic(
                "W3045",
                "AccessControl property is deprecated. Use bucket policies instead",
                m,
                name,
                "Properties.AccessControl",
                Some("Remove AccessControl and use an AWS::S3::BucketPolicy resource"),
            ));
        }
    }

    for name in m.resources_of_type("AWS::S3::Bucket") {
        if let Some(res) = m.resources.get(name.as_str())
            && res.properties.contains_key("AccessControl")
            && let Some(serde_json::Value::String(ac)) = resolve_concrete(m, name, "Properties.AccessControl")
            // OwnershipControls is only required for ACLs that grant access to
            // other accounts. These owner-scoped ACLs need no OwnershipControl.
            && !matches!(ac.as_str(), "Private" | "BucketOwnerFullControl" | "BucketOwnerRead")
            && !has_effective_ownership_controls(m, name)
        {
            out.push(make_resource_diagnostic(
                "E3045",
                "A bucket with 'AccessControl' set should also have at least one 'OwnershipControl' configured",
                m,
                name,
                KEY_PROPERTIES,
                Some("Add OwnershipControls to the bucket when using AccessControl"),
            ));
        }
    }

    // W3663: a Lambda Permission needs SourceAccount when its SourceArn cannot by
    // itself pin the calling account. That is the case when the SourceArn either
    // references an S3 bucket (bucket ARNs carry no account id) or is a literal
    // ARN string with no ':<12-digit-account>:' segment. The Principal is
    // irrelevant - keying on it (e.g. "s3.amazonaws.com") both misses the string
    // case and over-fires when SourceArn is absent entirely.
    for name in m.resources_of_type("AWS::Lambda::Permission") {
        let source_account_set =
            m.resources.get(name.as_str()).map(|r| r.properties.contains_key("SourceAccount")).unwrap_or(false);
        if source_account_set {
            continue;
        }
        let source_arn_is_s3_bucket = m
            .follow_ref(name, "Properties.SourceArn")
            .and_then(|target| m.resources.get(target))
            .map(|r| r.resource_type == "AWS::S3::Bucket")
            .unwrap_or(false);
        // The string branch only tests a genuinely literal SourceArn. A value
        // supplied via a Ref/GetAtt/Sub (even one that resolves to a concrete
        // account-less string) is not folded into the pattern check - only a
        // literal string is pattern-matched here.
        let source_arn_string_without_account = !m.is_from_intrinsic(name, "Properties.SourceArn")
            && resolve_concrete(m, name, "Properties.SourceArn")
                .as_ref()
                .and_then(|v| v.as_str())
                .map(|arn| !ARN_HAS_ACCOUNT_RE.is_match(arn))
                .unwrap_or(false);
        if source_arn_is_s3_bucket || source_arn_string_without_account {
            out.push(make_resource_diagnostic(
                "W3663",
                "Lambda Permission with a SourceArn that has no account id should also specify SourceAccount",
                m,
                name,
                KEY_PROPERTIES,
                Some("Add SourceAccount property"),
            ));
        }
    }

    let sub_filters = m.resources_of_type("AWS::Logs::SubscriptionFilter");
    let mut lg_counts: HashMap<String, Vec<&str>> = HashMap::new();
    for name in sub_filters {
        if let Some(serde_json::Value::String(lg)) = resolve_concrete(m, name, "Properties.LogGroupName") {
            lg_counts.entry(lg).or_default().push(name);
        } else if let Some(ref_target) = m.follow_ref(name, "Properties.LogGroupName") {
            let key = format!("__ref:{}", ref_target);
            lg_counts.entry(key).or_default().push(name);
        }
    }
    for (lg, names) in &lg_counts {
        if names.len() > 2 {
            let display = lg.strip_prefix("__ref:").unwrap_or(lg);
            out.push(make_resource_diagnostic(
                "E2529",
                &format!("Log group '{}' has {} subscription filters, maximum is 2", display, names.len()),
                m,
                names[0],
                "",
                None,
            ));
        }
    }

    out.extend(lambda_log_level_format_diagnostics(m));
    out.extend(omni_dashboard_body_diagnostics(m));

    for name in m.resources_of_type("AWS::Lambda::Function") {
        if let Some(snap) = resolve_concrete(m, name, "Properties.SnapStart")
            && snap.get("ApplyOn").and_then(|a| a.as_str()) == Some("PublishedVersions")
            && let Some(serde_json::Value::String(rt)) = resolve_concrete(m, name, "Properties.Runtime")
            && !snapstart_runtime_supported(
                &rt,
                &ctx.cached_data.rule_tables.snapstart_runtime_prefixes,
                &ctx.cached_data.rule_tables.snapstart_unsupported_runtime_prefixes,
                &ctx.cached_data.rule_tables.snapstart_unsupported_runtimes,
            )
        {
            out.push(make_resource_diagnostic(
                "E2530",
                &format!("SnapStart is not supported with runtime '{}'", rt),
                m,
                name,
                "Properties.SnapStart.ApplyOn",
                Some("Use a supported Python, Java, or .NET runtime"),
            ));
        }
    }

    // SnapStart enabled in an unsupported region. Only fires when a
    // region is explicitly configured and absent from the supported regions list.
    let snapstart_supported_regions = &ctx.cached_data.rule_tables.snapstart_supported_regions;
    if let Some(region) = ctx.region.as_ref()
        && !snapstart_supported_regions.iter().any(|sr| sr == region)
    {
        for name in m.resources_of_type("AWS::Lambda::Function") {
            if let Some(snap) = resolve_concrete(m, name, "Properties.SnapStart")
                && snap.get("ApplyOn").and_then(|a| a.as_str()) == Some("PublishedVersions")
            {
                out.push(make_resource_diagnostic(
                    "E2530",
                    &format!("SnapStart is not supported in region '{}'", region),
                    m,
                    name,
                    "Properties.SnapStart.ApplyOn",
                    Some("Deploy to a region that supports SnapStart or disable SnapStart"),
                ));
            }
        }
    }

    for name in m.resources_of_type("AWS::CloudFront::Distribution") {
        if let Some(serde_json::Value::Array(aliases)) =
            resolve_concrete(m, name, "Properties.DistributionConfig.Aliases")
        {
            for (i, alias) in aliases.iter().enumerate() {
                if let Some(s) = alias.as_str() {
                    let path = format!("Properties.DistributionConfig.Aliases.{}", i);
                    // Wildcard must only appear as the leftmost label (e.g. *.example.com).
                    // `email.*.example.com` or any `.*.` in the middle is invalid.
                    if s.contains(".*.") {
                        out.push(make_resource_diagnostic(
                            "E3013",
                            &format!("CloudFront alias '{}' has wildcard in invalid position", s),
                            m,
                            name,
                            &path,
                            None,
                        ));
                    } else if !DOMAIN_RE.is_match(s) {
                        out.push(make_resource_diagnostic(
                            "E3013",
                            &format!("CloudFront alias '{}' is not a valid domain name", s),
                            m,
                            name,
                            &path,
                            None,
                        ));
                    }
                }
            }
        }
    }

    for name in m.resources_of_type("AWS::CodeBuild::Project") {
        if let Some(target) = m.follow_ref(name, "Properties.ServiceRole")
            && let Some(target_res) = m.resources.get(target)
            && target_res.resource_type == "AWS::IAM::Role"
            && let Some(serde_json::Value::String(path)) = resolve_concrete(m, target, "Properties.Path")
            && path != "/"
        {
            out.push(make_resource_diagnostic(
                "E3050",
                &format!("Ref to IAM role '{}' with Path '{}' - use GetAtt {}.Arn instead", target, path, target),
                m,
                name,
                "Properties.ServiceRole",
                Some("Switch from Ref to !GetAtt <Role>.Arn when Path is not '/'"),
            ));
        }
    }

    for (name, res) in &m.resources {
        if res.properties.len() > 50 {
            out.push(make_resource_diagnostic(
                "E3010",
                &format!("Resource has {} properties, maximum is 50", res.properties.len()),
                m,
                name,
                "",
                None,
            ));
        }
    }

    // Advisory for duplicate scalar items in a list that permits duplicates. A
    // list whose schema requires uniqueItems is covered by the Fatal uniqueItems
    // check instead, so it is excluded here. The `Command` property of
    // run-command resources legitimately repeats values and is exempt.
    {
        let schema_metadata = ctx.cached_data.schema_metadata_catalog();
        for (name, res) in &m.resources {
            let Some(type_meta) = schema_metadata.get(&res.resource_type) else {
                continue;
            };
            for prop in res.properties.keys() {
                if prop == "Command" {
                    continue;
                }
                // Only a property the schema actually defines can be a "list that
                // permits duplicates"; an unknown property is a structural error
                // handled elsewhere.
                if !type_meta.property_types.contains_key(prop) {
                    continue;
                }
                let requires_unique = type_meta
                    .property_constraints
                    .get(prop)
                    .and_then(|constraints| constraints.unique_items)
                    .unwrap_or(false);
                if requires_unique {
                    continue;
                }
                let path = format!("Properties.{}", prop);
                let Some(rv) = m.resolve_deep(name, &path).or_else(|| m.resolve(name, &path).cloned()) else {
                    continue;
                };
                let ResolvedValue::Concrete { value: arr } = &rv else {
                    continue;
                };
                let Some(items) = arr.as_array() else {
                    continue;
                };
                // Distinct intrinsics (e.g. two different Refs) can each resolve to
                // the same placeholder and look like duplicates; only literal items
                // are advisory, so skip the list if any element came from an
                // intrinsic function.
                let any_intrinsic_item =
                    (0..items.len()).any(|i| m.is_from_intrinsic(name, &format!("{}.{}", path, i)));
                if m.is_from_intrinsic(name, &path) || any_intrinsic_item {
                    continue;
                }
                if let Some(dup) = first_duplicate_scalar(items) {
                    out.push(make_resource_diagnostic(
                        "I3037",
                        &format!("Array property '{}' contains duplicate value: {}", prop, dup),
                        m,
                        name,
                        &path,
                        None,
                    ));
                }
            }
        }
    }

    let prev_gen_re = &ctx.cached_data.previous_generation_instance_regex;
    for rpp in &ctx.cached_data.rule_tables.previous_generation_instance_property_paths {
        let path = full_property_path(rpp);
        for name in m.resources_of_type(&rpp.resource_type) {
            // Only literal string instance types are checked; a value that comes
            // from a parameter Ref or other intrinsic is left alone because its
            // deploy-time value is not known here (the default is just one of many
            // possible values). Skip those to avoid flagging a parameter default
            // the author may never use.
            if m.is_from_parameter(name, &path) || m.is_from_intrinsic(name, &path) {
                continue;
            }
            if let Some(serde_json::Value::String(val)) = resolve_concrete(m, name, &path)
                && prev_gen_re.is_match(&val)
            {
                out.push(make_resource_diagnostic(
                    "I3100",
                    &format!("Previous generation instance type '{}' - consider upgrading", val),
                    m,
                    name,
                    &path,
                    Some("Upgrade to a current generation instance type"),
                ));
            }
        }
    }

    for name in m.resources_of_type("AWS::ECS::Service") {
        if let Some(target) = m.follow_ref(name, "Properties.TaskDefinition")
            && let Some(_td) = m.resources.get(target)
            && resolve_concrete(m, target, "Properties.NetworkMode").as_ref().and_then(|v| v.as_str()) == Some("awsvpc")
            && !m
                .resources
                .get(name.as_str())
                .map(|r| r.properties.contains_key("NetworkConfiguration"))
                .unwrap_or(false)
        {
            out.push(make_resource_diagnostic(
                "E3052",
                "NetworkConfiguration required when TaskDefinition NetworkMode is 'awsvpc'",
                m,
                name,
                "",
                None,
            ));
        }
    }

    // Fires both when the TaskDefinition omits RequiresCompatibilities entirely and
    // when it's present but missing the FARGATE value.
    let mut reported_task_definitions = HashSet::new();
    for name in m.resources_of_type("AWS::ECS::Service") {
        if resolve_concrete(m, name, "Properties.LaunchType").as_ref().and_then(|v| v.as_str()) != Some("FARGATE") {
            continue;
        }
        let Some(target) = m.follow_ref(name, "Properties.TaskDefinition") else {
            continue;
        };
        // FARGATE is only required in RequiresCompatibilities when the task
        // definition uses a non-awsvpc network mode. An awsvpc task definition is
        // already Fargate-compatible, so it is exempt.
        if resolve_concrete(m, target, "Properties.NetworkMode").as_ref().and_then(|v| v.as_str()) == Some("awsvpc") {
            continue;
        }
        let compat_rv = m
            .resolve_deep(target, "Properties.RequiresCompatibilities")
            .or_else(|| m.resolve(target, "Properties.RequiresCompatibilities").cloned());
        let compat_strings: Vec<&str> = match compat_rv.as_ref() {
            Some(ResolvedValue::Concrete { value: v }) => {
                v.as_array().map(|arr| arr.iter().filter_map(|x| x.as_str()).collect()).unwrap_or_default()
            }
            Some(ResolvedValue::List { items }) => items
                .iter()
                .filter_map(|it| match it {
                    ResolvedValue::Concrete { value: v } => v.as_str(),
                    _ => None,
                })
                .collect(),
            _ => Vec::new(),
        };
        if compat_strings.contains(&"FARGATE") || !reported_task_definitions.insert(target) {
            continue;
        }
        let rendered = if compat_strings.is_empty() { render_str_list([""]) } else { render_str_list(&compat_strings) };
        out.push(make_resource_diagnostic(
            "E3054",
            &format!("{} does not contain items matching 'FARGATE'", rendered),
            m,
            target,
            "Properties.RequiresCompatibilities",
            Some("Add 'FARGATE' to RequiresCompatibilities"),
        ));
    }

    for name in m.resources_of_type("AWS::CodePipeline::Pipeline") {
        if let Some(serde_json::Value::Array(stages)) = resolve_concrete(m, name, "Properties.Stages") {
            let mut seen_outputs = HashSet::new();
            for (si, stage) in stages.iter().enumerate() {
                let stage_name = stage.get("Name").and_then(|n| n.as_str()).unwrap_or("unknown");
                if let Some(actions) = stage.get("Actions").and_then(|a| a.as_array()) {
                    for action in actions {
                        let aname = action.get("Name").and_then(|n| n.as_str()).unwrap_or("unknown");
                        if let Some(outs) = action.get("OutputArtifacts").and_then(|o| o.as_array()) {
                            for o in outs {
                                if let Some(n) = o.get("Name").and_then(|n| n.as_str())
                                    && !seen_outputs.insert(n.to_string())
                                {
                                    out.push(make_resource_diagnostic(
                                        "E3701",
                                        &format!("Duplicate OutputArtifact name '{}'", n),
                                        m,
                                        name,
                                        "",
                                        None,
                                    ));
                                }
                            }
                        }
                        if si > 0
                            && let Some(ins) = action.get("InputArtifacts").and_then(|i| i.as_array())
                        {
                            for i in ins {
                                if let Some(n) = i.get("Name").and_then(|n| n.as_str())
                                    && !seen_outputs.contains(n)
                                {
                                    out.push(make_resource_diagnostic("E3701", &format!("InputArtifact '{}' in stage '{}' action '{}' does not reference a previously defined OutputArtifact", n, stage_name, aname), m, name, "", None));
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    for name in m.resources_of_type("AWS::CodePipeline::Pipeline") {
        // Resolve Stages preserving Fn::If so artifact lists authored behind a
        // conditional keep both branches; the count check enumerates them.
        let stages_json =
            m.resolve_deep(name, "Properties.Stages").map(|rv| resolved_to_json_preserving_conditionals(&rv));
        if let Some(serde_json::Value::Array(stages)) = stages_json {
            for stage in &stages {
                if let Some(actions) = stage.get("Actions").and_then(|a| a.as_array()) {
                    for action in actions {
                        let action_type_id = action.get("ActionTypeId");
                        let owner = action_type_id.and_then(|a| a.get("Owner")).and_then(|c| c.as_str());
                        let category = action_type_id.and_then(|a| a.get("Category")).and_then(|c| c.as_str());
                        let provider = action_type_id.and_then(|a| a.get("Provider")).and_then(|c| c.as_str());
                        // Artifact-count constraints are keyed on the full
                        // Owner/Category/Provider tuple. A category alone is
                        // ambiguous (e.g. AWS/Deploy/CloudFormation allows 0 input
                        // artifacts while AWS/Deploy/CodeDeploy requires 1). Skip
                        // when the tuple is unknown.
                        let (Some(owner), Some(category), Some(provider)) = (owner, category, provider) else {
                            continue;
                        };
                        let aname = action.get("Name").and_then(|n| n.as_str()).unwrap_or("unknown");
                        let key = format!("{owner}/{category}/{provider}");
                        if let Some(counts) = ctx.cached_data.codepipeline_artifact_counts.get(&key) {
                            // An artifact list may be authored directly or wrapped
                            // in an Fn::If; enumerate every branch's count (walk each
                            // path) so a violation in ANY branch is reported, and
                            // dedupe so equal counts are not double-reported.
                            for actual_in in artifact_count_scenarios(action.get("InputArtifacts")) {
                                if actual_in < counts.min_input {
                                    out.push(make_resource_diagnostic(
                                        "E3702",
                                        &format!(
                                            "Action '{}' ({}) has {} input artifacts, expected at least {}",
                                            aname, key, actual_in, counts.min_input
                                        ),
                                        m,
                                        name,
                                        "",
                                        None,
                                    ));
                                }
                                if actual_in > counts.max_input {
                                    out.push(make_resource_diagnostic(
                                        "E3702",
                                        &format!(
                                            "Action '{}' ({}) has {} input artifacts, expected at most {}",
                                            aname, key, actual_in, counts.max_input
                                        ),
                                        m,
                                        name,
                                        "",
                                        None,
                                    ));
                                }
                            }
                            for actual_out in artifact_count_scenarios(action.get("OutputArtifacts")) {
                                if actual_out < counts.min_output {
                                    out.push(make_resource_diagnostic(
                                        "E3702",
                                        &format!(
                                            "Action '{}' ({}) has {} output artifacts, expected at least {}",
                                            aname, key, actual_out, counts.min_output
                                        ),
                                        m,
                                        name,
                                        "",
                                        None,
                                    ));
                                }
                                if actual_out > counts.max_output {
                                    out.push(make_resource_diagnostic(
                                        "E3702",
                                        &format!(
                                            "Action '{}' ({}) has {} output artifacts, expected at most {}",
                                            aname, key, actual_out, counts.max_output
                                        ),
                                        m,
                                        name,
                                        "",
                                        None,
                                    ));
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    for name in m.resources_of_type("AWS::CodePipeline::Pipeline") {
        if let Some(serde_json::Value::Array(stages)) = resolve_concrete(m, name, "Properties.Stages") {
            for stage in &stages {
                if let Some(actions) = stage.get("Actions").and_then(|a| a.as_array()) {
                    for action in actions {
                        if let Some(tp) =
                            action.get("Configuration").and_then(|c| c.get("TemplatePath")).and_then(|t| t.as_str())
                            && tp.contains("::")
                        {
                            let artifact = tp.split("::").next().unwrap_or("");
                            let input_names: HashSet<&str> = action
                                .get("InputArtifacts")
                                .and_then(|i| i.as_array())
                                .map(|arr| arr.iter().filter_map(|a| a.get("Name").and_then(|n| n.as_str())).collect())
                                .unwrap_or_default();
                            if !input_names.contains(artifact) {
                                out.push(make_resource_diagnostic(
                                    "E3703",
                                    &format!("TemplatePath artifact '{}' is not one of the InputArtifacts", artifact),
                                    m,
                                    name,
                                    "",
                                    None,
                                ));
                            }
                        }
                    }
                }
            }
        }
    }

    out.extend(sqs_event_source_timeout_diagnostics(m));
    out.extend(event_pattern_diagnostics(m));
    out.extend(guardduty_detector_configuration_diagnostics(m));
    out.extend(certificate_validation_domain_diagnostics(m));
    out.extend(lambda_environment_size_diagnostics(m));
    out.extend(lambda_layer_arn_length_diagnostics(m, ctx.region.as_deref()));
    out.extend(event_source_mapping_stream_starting_position_diagnostics(m));
    out.extend(event_source_mapping_queue_starting_position_diagnostics(m));
    out.extend(lambda_zip_file_runtime_diagnostics(m));
    out.extend(dynamodb_on_demand_throughput_diagnostics(m));
    out.extend(dynamodb_key_schema_order_diagnostics(m));
    out.extend(replication_group_valkey_transit_encryption_diagnostics(m));
    out.extend(db_instance_cluster_storage_encrypted_diagnostics(m));
    out.extend(db_instance_backup_retention_period_diagnostics(m));
    out.extend(cloudwatch_alarm_period_diagnostics(m));
    out.extend(aurora_instance_cluster_managed_property_diagnostics(m));
    out.extend(aurora_cluster_configuration_diagnostics(m));
    out.extend(multi_az_cluster_configuration_diagnostics(m));
    out.extend(db_cluster_scaling_configuration_diagnostics(m));
    out.extend(target_group_target_type_diagnostics(m));
    out.extend(target_group_health_check_protocol_diagnostics(m));
    out.extend(container_awslogs_options_diagnostics(m));
    out.extend(private_ip_address_primary_conflict_diagnostics(m));
    out.extend(security_group_all_ports_diagnostics(m));
    out.extend(listener_rule_geneve_target_group_diagnostics(m));
    out.extend(target_tracking_scaling_group_size_diagnostics(m));
    out.extend(fargate_service_log_driver_diagnostics(
        m,
        &ctx.cached_data.fargate_supported_log_drivers,
        &ctx.cached_data.fargate_supported_log_driver_fix,
    ));
    out.extend(launch_template_security_group_vpc_diagnostics(m));

    for name in m.resources_of_type("AWS::SSM::Document") {
        if let Some(content) = resolve_concrete(m, name, "Properties.Content")
            && content.is_object()
            && content.get("schemaVersion").is_none()
        {
            out.push(make_resource_diagnostic(
                "E3051",
                "SSM Document Content must include 'schemaVersion'",
                m,
                name,
                "Properties.Content",
                None,
            ));
        }
    }

    for name in m.resources_of_type("AWS::S3::Bucket") {
        if let Some(serde_json::Value::Array(configs)) =
            resolve_concrete(m, name, "Properties.IntelligentTieringConfigurations")
        {
            for (config_idx, config) in configs.iter().enumerate() {
                if let Some(tierings) = config.get("Tierings").and_then(|t| t.as_array()) {
                    for (tier_idx, tier) in tierings.iter().enumerate() {
                        if let Some(days) = tier.get("Days").and_then(|d| d.as_i64()) {
                            let access_tier = tier.get("AccessTier").and_then(|a| a.as_str()).unwrap_or("");
                            let path = format!(
                                "Properties.IntelligentTieringConfigurations[{}].Tierings[{}].Days",
                                config_idx, tier_idx
                            );
                            if access_tier == "ARCHIVE_ACCESS" && !(90..=730).contains(&days) {
                                out.push(make_resource_diagnostic(
                                    "E3061",
                                    &format!("Days {} for ARCHIVE_ACCESS must be between 90 and 730", days),
                                    m,
                                    name,
                                    &path,
                                    Some("Set Days between 90 and 730"),
                                ));
                            }
                            if access_tier == "DEEP_ARCHIVE_ACCESS" && !(180..=730).contains(&days) {
                                out.push(make_resource_diagnostic(
                                    "E3061",
                                    &format!("Days {} for DEEP_ARCHIVE_ACCESS must be between 180 and 730", days),
                                    m,
                                    name,
                                    &path,
                                    Some("Set Days between 180 and 730"),
                                ));
                            }
                        }
                    }
                }
            }
        }
    }

    for name in m.resources_of_type("AWS::Lambda::Function") {
        out.extend(snapstart_without_published_version(m, name));
    }

    for (name, res) in &m.resources {
        for (prop, val) in &res.properties {
            if !prop.ends_with("Arn") {
                continue;
            }
            // Collapse an Fn::If-wrapped value to its resolved (true-branch) form
            // before inspecting it, so a hardcoded ARN behind Fn::If is still
            // flagged. Matching the raw `val` against Concrete alone would skip a
            // Conditional. Every matching property is reported, not just the first.
            let resolved = resolved_to_json_best_effort(val);
            if let Some(s) = resolved.as_str()
                && s.starts_with("arn:")
                && !crate::functions::contains_unresolvable_content(val)
            {
                out.push(make_resource_diagnostic(
                    "W9002",
                    &format!("Property '{}' has a hardcoded ARN - use Ref, GetAtt, or a parameter instead", prop),
                    m,
                    name,
                    &format!("Properties.{}", prop),
                    None,
                ));
            }
        }
    }

    let has_sam_for_w1020 = m.transforms.iter().any(|t| t == TRANSFORM_SERVERLESS);
    if !has_sam_for_w1020 {
        for (name, res) in &m.resources {
            for p in &res.diagnostics.redundant_subs {
                out.push(make_resource_diagnostic(
                    "W1020",
                    "Fn::Sub isn't needed because there are no variables",
                    m,
                    name,
                    p,
                    None,
                ));
            }
        }
    }

    for (name, res) in &m.resources {
        for (prop, val) in &res.properties {
            check_dynamic_ref_spaces(&mut out, m, name, &format!("Properties.{}", prop), val);
        }
    }

    if let Some(resources) = input.get(FIELD_RESOURCES).and_then(|r| r.as_object()) {
        for (name, res) in resources {
            if let Some(edges) = res.get(FIELD_OUTGOING_REFS).and_then(|r| r.as_array()) {
                for edge in edges {
                    let target = edge.get(FIELD_TARGET).and_then(|t| t.as_str()).unwrap_or("");
                    let sp = edge.get(FIELD_SOURCE_PATH).and_then(|p| p.as_str()).unwrap_or("");
                    if sp.starts_with("Metadata")
                        && let Some(param) = m.parameters.get(target)
                        && param.no_echo
                    {
                        out.push(make_resource_diagnostic(
                            "W2010",
                            &format!("Don't use 'NoEcho' parameter '{}' in resource metadata", target),
                            m,
                            name,
                            sp,
                            Some("Move the parameter reference out of Metadata or remove NoEcho"),
                        ));
                    }
                }
            }
        }
    }

    if let Some(resources) = input.get(FIELD_RESOURCES).and_then(|r| r.as_object()) {
        for (name, res) in resources {
            if let Some(edges) = res.get(FIELD_OUTGOING_REFS).and_then(|r| r.as_array()) {
                for edge in edges {
                    if edge.get(FIELD_KIND).and_then(|k| k.as_str()) == Some(EDGE_KIND_SELECT)
                        && let Some(idx) = edge.get("index").and_then(|i| i.as_i64())
                        && idx < 0
                    {
                        out.push(make_resource_diagnostic(
                            "F1050",
                            "Fn::Select index must be a non-negative integer",
                            m,
                            name,
                            "",
                            None,
                        ));
                    }
                }
            }
        }
    }

    const UNIQUE_ARRAY_PROPS: &[&str] = &[
        "AvailabilityZones",
        "SecurityGroupIds",
        "SecurityGroups",
        "SubnetIds",
        "Subnets",
        "RequiresCompatibilities",
        "PlacementConstraints",
    ];
    // A property whose items must be unique must not repeat a value. Two entries
    // are only reported when they are provably one value: an entry that resolves
    // before deployment is settled by its contents, and an entry that stays opaque
    // is settled by the expression that produces it, since two entries written the
    // same way always read the same thing. When any entry offers neither, the
    // property is left alone - entries that merely look alike because their values
    // are unknowable are not a duplicate.
    for (name, res) in &m.resources {
        for prop in res.properties.keys() {
            if !UNIQUE_ARRAY_PROPS.contains(&prop.as_str()) {
                continue;
            }
            let path = format!("Properties.{}", prop);
            let resolved = m.resolve_deep(name, &path).or_else(|| m.resolve(name, &path).cloned());
            let Some(rv) = resolved else {
                continue;
            };
            let item_count = match &rv {
                ResolvedValue::Concrete { value: v } => match v.as_array() {
                    Some(arr) => arr.len(),
                    None => continue,
                },
                ResolvedValue::List { items } => items.len(),
                _ => continue,
            };
            if item_count < 2 {
                continue;
            }
            let identities: Vec<String> =
                (0..item_count).filter_map(|index| m.value_identity(name, &format!("{}.{}", path, index))).collect();
            if identities.len() != item_count {
                continue;
            }
            let mut seen = HashSet::new();
            let has_dup = identities.iter().any(|identity| !seen.insert(identity.clone()));
            if has_dup {
                out.push(make_resource_diagnostic(
                    "W9007",
                    &format!("Array property '{}' contains duplicate values", prop),
                    m,
                    name,
                    &path,
                    None,
                ));
            }
        }
    }

    if let Some(mappings) = input.get(FIELD_MAPPINGS).and_then(|m| m.as_object()) {
        for (map_name, level1) in mappings {
            if !level1.is_object() {
                out.push(make_resource_diagnostic(
                    "F0050",
                    &format!("Mapping '{}' must be a map", map_name),
                    m,
                    "",
                    &format!("Mappings/{}", map_name),
                    None,
                ));
            } else if let Some(obj) = level1.as_object() {
                for (k1, level2) in obj {
                    if !level2.is_object() {
                        out.push(make_resource_diagnostic(
                            "F0050",
                            &format!("Mapping '{}' second level key '{}' must be a map", map_name, k1),
                            m,
                            "",
                            &format!("Mappings/{}/{}", map_name, k1),
                            None,
                        ));
                    }
                }
            }
        }
    }

    {
        if let Some(resources) = input.get(FIELD_RESOURCES).and_then(|r| r.as_object()) {
            for (name, res) in resources {
                if let Some(edges) = res.get(FIELD_OUTGOING_REFS).and_then(|r| r.as_array()) {
                    for edge in edges {
                        if edge.get(FIELD_KIND).and_then(|k| k.as_str()) != Some(EDGE_KIND_REF) {
                            continue;
                        }
                        let target = edge.get(FIELD_TARGET).and_then(|t| t.as_str()).unwrap_or("");
                        let sp = edge.get(FIELD_SOURCE_PATH).and_then(|p| p.as_str()).unwrap_or("");
                        if let Some(param) = m.parameters.get(target) {
                            if let Some(ref def) = param.default {
                                // ImageId: only fire if Default fails AMI pattern
                                if sp.ends_with("ImageId")
                                    && param.param_type == PARAM_TYPE_STRING
                                    && !AMI_ID_RE.is_match(def)
                                {
                                    out.push(make_resource_diagnostic(
                                        "W1030",
                                        &format!(
                                            "{{'Ref': '{}'}} is not a 'AWS::EC2::Image.Id' when 'Ref' is resolved",
                                            target
                                        ),
                                        m,
                                        name,
                                        sp,
                                        Some("Use parameter type AWS::EC2::Image::Id"),
                                    ));
                                }
                                // CidrBlock: fire if Default fails strict CIDR validation (host bits set)
                                if (sp.ends_with("CidrBlock") || sp.ends_with("DestinationCidrBlock"))
                                    && param.param_type == PARAM_TYPE_STRING
                                    && !is_valid_cidr_strict(def)
                                {
                                    out.push(make_resource_diagnostic(
                                        "W1030",
                                        &format!(
                                            "{{'Ref': '{}'}} is not a 'ipv4-network' when 'Ref' is resolved",
                                            target
                                        ),
                                        m,
                                        name,
                                        sp,
                                        Some("Validate the parameter value matches CIDR format"),
                                    ));
                                }
                            }

                            // SecurityGroup.Id: not validated without concrete default
                            // Subnet.Id: not validated without concrete default
                            // VPC.Id: not validated without concrete default

                            // VPC.Id: parameter default fails VPC ID pattern
                            if sp.ends_with("VpcId")
                                && param.param_type == "AWS::EC2::VPC::Id"
                                && let Some(ref def) = param.default
                                && !W1030_VPC_RE.is_match(def)
                            {
                                out.push(make_resource_diagnostic("W1030",
                                            &format!("{{'Ref': '{}'}} is not a 'AWS::EC2::VPC.Id' with pattern '^vpc-(([0-9A-Fa-f]{{8}})|([0-9A-Fa-f]{{17}}))$' when 'Ref' is resolved", target),
                                            m, name, sp, None));
                            }
                        }
                    }
                }
            }
        }
    }

    let getatt_format: HashMap<(&str, &str), &str> = [
        (("AWS::EC2::SecurityGroup", "GroupId"), "AWS::EC2::SecurityGroup.Id"),
        (("AWS::EC2::SecurityGroup", "GroupName"), "AWS::EC2::SecurityGroup.Name"),
        (("AWS::EC2::VPC", "DefaultSecurityGroup"), "AWS::EC2::SecurityGroup.Id"),
        (("AWS::Logs::LogGroup", "Arn"), "AWS::Logs::LogGroup.Arn"),
    ]
    .into_iter()
    .collect();
    if let Some(resources) = input.get(FIELD_RESOURCES).and_then(|r| r.as_object()) {
        for (name, res) in resources {
            if let Some(edges) = res.get(FIELD_OUTGOING_REFS).and_then(|r| r.as_array()) {
                for edge in edges {
                    if edge.get(FIELD_KIND).and_then(|k| k.as_str()) != Some(EDGE_KIND_GET_ATT) {
                        continue;
                    }
                    let target = edge.get(FIELD_TARGET).and_then(|t| t.as_str()).unwrap_or("");
                    let attr = edge.get(FIELD_ATTR).and_then(|a| a.as_str()).unwrap_or("");
                    let sp = edge.get(FIELD_SOURCE_PATH).and_then(|p| p.as_str()).unwrap_or("");
                    if let Some(target_res) = m.resources.get(target) {
                        let src_fmt =
                            getatt_format.get(&(target_res.resource_type.as_str(), attr)).copied().unwrap_or("");
                        let dest_fmt = if sp.contains("GroupSet") {
                            "AWS::EC2::SecurityGroup.Id"
                        } else if sp.contains("awslogs-group") {
                            "AWS::Logs::LogGroup.Name"
                        } else {
                            ""
                        };
                        if !src_fmt.is_empty() && !dest_fmt.is_empty() && src_fmt != dest_fmt {
                            out.push(make_resource_diagnostic(
                                "E1040",
                                &format!(
                                    "{{'Fn::GetAtt': ['{}', '{}']}} does not match destination format of '{}'",
                                    target, attr, dest_fmt
                                ),
                                m,
                                name,
                                sp,
                                Some("Use the correct GetAtt attribute"),
                            ));
                        }
                    }
                }
            }
        }
    }

    let ref_type_ok: HashMap<(&str, &str), bool> = [
        (("AWS::EC2::VPC", "AWS::EC2::VPC.Id"), true),
        (("AWS::EC2::Subnet", "AWS::EC2::Subnet.Id"), true),
        (("AWS::EC2::SecurityGroup", "AWS::EC2::SecurityGroup.Id"), true),
        (("AWS::EC2::NetworkInterface", "AWS::EC2::NetworkInterface.Id"), true),
    ]
    .into_iter()
    .collect();
    if let Some(resources) = input.get(FIELD_RESOURCES).and_then(|r| r.as_object()) {
        for (name, res) in resources {
            if let Some(edges) = res.get(FIELD_OUTGOING_REFS).and_then(|r| r.as_array()) {
                for edge in edges {
                    if edge.get(FIELD_KIND).and_then(|k| k.as_str()) != Some(EDGE_KIND_REF) {
                        continue;
                    }
                    let target = edge.get(FIELD_TARGET).and_then(|t| t.as_str()).unwrap_or("");
                    let sp = edge.get(FIELD_SOURCE_PATH).and_then(|p| p.as_str()).unwrap_or("");
                    if let Some(target_res) = m.resources.get(target) {
                        let dest_fmt = if sp.ends_with("VpcId") {
                            "AWS::EC2::VPC.Id"
                        } else if sp.ends_with("SubnetId") {
                            "AWS::EC2::Subnet.Id"
                        } else if sp.ends_with("NetworkInterfaceId") {
                            "AWS::EC2::NetworkInterface.Id"
                        } else if sp.ends_with("SecurityGroupId") {
                            "AWS::EC2::SecurityGroup.Id"
                        } else {
                            ""
                        };
                        if !dest_fmt.is_empty()
                            && !ref_type_ok.contains_key(&(target_res.resource_type.as_str(), dest_fmt))
                        {
                            out.push(make_resource_diagnostic(
                                "E1041",
                                &format!("{{'Ref': '{}'}} does not match destination format of '{}'", target, dest_fmt),
                                m,
                                name,
                                sp,
                                Some("Use a Ref to a resource whose type matches the expected format"),
                            ));
                        }
                        // Non-VPC SecurityGroup Ref used where SecurityGroup.Id expected
                        if target_res.resource_type == "AWS::EC2::SecurityGroup"
                            && sp.ends_with("SecurityGroupId")
                            && !target_res.properties.contains_key("VpcId")
                        {
                            out.push(make_resource_diagnostic(
                                "E1041",
                                &format!(
                                    "{{'Ref': '{}'}} with formats ['AWS::EC2::SecurityGroup.Name'] does not match destination format of 'AWS::EC2::SecurityGroup.Id'",
                                    target
                                ),
                                m,
                                name,
                                sp,
                                Some("Use a Ref to a resource whose type matches the expected format"),
                            ));
                        }
                    }
                }
            }
        }
    }

    if let Some(resources) = input.get(FIELD_RESOURCES).and_then(|resources| resources.as_object()) {
        for (name, _resource) in resources {
            let schema_declares_tags = m
                .resources
                .get(name)
                .and_then(|resolved| ctx.cached_data.schema_metadata_catalog().get(&resolved.resource_type))
                .is_some_and(|metadata| metadata.properties.iter().any(|property| property == "Tags"));
            if !schema_declares_tags {
                continue;
            }
            for (index, conditions) in
                m.list_object_missing_required_field_scenarios(name, "Properties.Tags", "Key", "Value")
            {
                let property_path = format!("Properties.Tags.{index}");
                let source_path =
                    m.scenario_source_path(name, &property_path, &conditions).unwrap_or_else(|| property_path.clone());
                let mut diagnostic = make_resource_diagnostic_at_source(
                    "E3024",
                    "'Key' is a required property",
                    m,
                    name,
                    &property_path,
                    &source_path,
                    Some("Tag Key cannot be null or AWS::NoValue"),
                );
                diagnostic.condition_scenario = (!conditions.is_empty()).then_some(conditions);
                out.push(diagnostic);
            }
            if let Some(conditions) = m.duplicate_object_field_value_scenario(name, "Properties.Tags", "Key") {
                let source_path = m
                    .scenario_source_path(name, "Properties.Tags", &conditions)
                    .unwrap_or_else(|| "Properties.Tags".to_string());
                let mut diagnostic = make_resource_diagnostic_at_source(
                    "E3024",
                    "Tag keys must be unique",
                    m,
                    name,
                    "Properties.Tags",
                    &source_path,
                    Some("Use a different Key for each tag"),
                );
                diagnostic.condition_scenario = (!conditions.is_empty()).then_some(conditions);
                out.push(diagnostic);
            }
        }
    }

    // emitted false positives when a conditional was nested inside a specific property
    // (e.g., Stack.Properties.Parameters = Fn::If). Nested-stack parameter validation
    // is covered by the dedicated schema/guard checks for AWS::CloudFormation::Stack.

    for svc_name in m.resources_of_type("AWS::ECS::Service") {
        let td_id = match m.follow_ref(svc_name, "Properties.TaskDefinition") {
            Some(id) => id.to_string(),
            None => continue,
        };
        // Use best-effort JSON conversion so partially-resolved (List, Map) values are
        // still traversable. resolve_concrete would reject anything that isn't a flat
        // Concrete serde value, which is the usual shape for multi-level resource props.
        let lbs = match m
            .resolve_deep(svc_name, "Properties.LoadBalancers")
            .or_else(|| m.resolve(svc_name, "Properties.LoadBalancers").cloned())
        {
            Some(rv) => match resolved_to_json_best_effort(&rv) {
                serde_json::Value::Array(a) => a,
                _ => continue,
            },
            None => continue,
        };
        let cdefs = match m
            .resolve_deep(&td_id, "Properties.ContainerDefinitions")
            .or_else(|| m.resolve(&td_id, "Properties.ContainerDefinitions").cloned())
        {
            Some(rv) => match resolved_to_json_best_effort(&rv) {
                serde_json::Value::Array(a) => a,
                _ => continue,
            },
            None => continue,
        };
        for (i, lb) in lbs.iter().enumerate() {
            let cn = lb.get("ContainerName").and_then(|v| v.as_str()).unwrap_or("");
            let cp = match lb.get("ContainerPort").and_then(coerce_port_to_string) {
                Some(port) => port,
                None => continue,
            };
            if cn.is_empty() {
                continue;
            }
            let has_dynamic = cdefs.iter().any(|c| {
                c.get("Name").and_then(|n| n.as_str()) == Some(cn)
                    && c.get("PortMappings")
                        .and_then(|p| p.as_array())
                        .map(|pms| {
                            pms.iter().any(|pm| {
                                pm.get("ContainerPort").and_then(coerce_port_to_string).as_deref() == Some(cp.as_str())
                                    && pm.get("HostPort").and_then(coerce_port_to_string).as_deref() == Some("0")
                            })
                        })
                        .unwrap_or(false)
            });
            if !has_dynamic {
                continue;
            }
            let tg_path = format!("Properties.LoadBalancers.{}.TargetGroupArn", i);
            if let Some(tg_id) = m.follow_ref(svc_name, &tg_path) {
                let present = m.resources.get(tg_id).is_some_and(|tg| tg.properties.contains_key("HealthCheckPort"));
                let wrong_ports: BTreeSet<String> = resolve_all_json(m, tg_id, "Properties.HealthCheckPort")
                    .iter()
                    .filter_map(health_check_port_scalar)
                    .filter(|p| p != "traffic-port")
                    .collect();
                let mut findings: Vec<(&str, String)> = wrong_ports
                    .into_iter()
                    .map(|p| {
                        (
                            "W3049",
                            format!(
                                "Container '{cn}' uses dynamic host port 0, so each task registers on an ephemeral port, but TargetGroup '{tg_id}' health-checks the fixed port '{p}'. The health check will not follow the traffic port unless '{p}' is separately served on every target. Use HealthCheckPort 'traffic-port' to health-check the port each target actually receives traffic on"
                            ),
                        )
                    })
                    .collect();
                if findings.is_empty() && !present {
                    findings.push((
                        "I3049",
                        format!(
                            "Container '{cn}' uses dynamic host port 0; TargetGroup '{tg_id}' omits HealthCheckPort, which defaults to 'traffic-port', so the health check follows each task's ephemeral port - the correct behavior for dynamic port mapping"
                        ),
                    ));
                }
                for (rule_id, message) in findings {
                    let mut diag =
                        make_resource_diagnostic(rule_id, &message, m, tg_id, "Properties.HealthCheckPort", None);
                    let svc_span = m.resource_span(svc_name, "Properties.LoadBalancers");
                    diag.related_resources.get_or_insert_with(Vec::new).push(RelatedResource {
                        resource: Some(ResourceRef {
                            id: Some(svc_name.to_string()),
                            resource_type: m.resources.get(svc_name).map(|r| r.resource_type.clone()),
                        }),
                        location: Some(SourceSpan {
                            start_line: svc_span.start_line,
                            start_column: svc_span.start_column,
                            end_line: svc_span.end_line,
                            end_column: svc_span.end_column,
                        }),
                        message: "Dynamic host port defined here".into(),
                    });
                    out.push(diag);
                }
            }
        }
    }

    for name in m.resources_of_type("AWS::IAM::Policy") {
        let doc_rv = m
            .resolve_deep(name, "Properties.PolicyDocument")
            .or_else(|| m.resolve(name, "Properties.PolicyDocument").cloned());
        let Some(rv) = doc_rv else {
            continue;
        };
        // Preserve Fn::If as `{"Fn::If": [cond, then, else]}` (rather
        // than collapsing to one branch) so the action-format check
        // can consider every branch's ARN - a resource is acceptable
        // if any reachable branch matches the action.
        let doc = resolved_to_json_preserving_conditionals(&rv);
        check_iam_action_resources(&mut out, m, name, &doc, &ctx.cached_data.iam_action_resource_patterns);
    }

    for finding in subnets_outside_vpc(m) {
        out.push(make_resource_diagnostic(
            "E3059",
            &finding.message,
            m,
            &finding.subnet_id,
            "Properties.CidrBlock",
            None,
        ));
    }

    {
        let mut resource_types: Vec<&String> = m
            .resources_by_type
            .keys()
            .filter(|resource_type| ctx.cached_data.primary_identifiers.contains_key(*resource_type))
            .collect();
        resource_types.sort_unstable();
        for resource_type in resource_types {
            let identifier_properties = &ctx.cached_data.primary_identifiers[resource_type];
            let conflicts = m.primary_identifier_conflicts(resource_type, identifier_properties);
            for (tuple, resources) in &conflicts {
                let message =
                    primary_identifier_conflict_message(resource_type, identifier_properties, tuple, resources);
                let path = if identifier_properties.len() == 1 {
                    format!("Properties.{}", identifier_properties[0])
                } else {
                    KEY_PROPERTIES.to_string()
                };
                for resource_id in resources {
                    out.push(make_resource_diagnostic("E3019", &message, m, resource_id, &path, None));
                }
            }
        }
    }

    for (name, res) in &m.resources {
        for s in &res.diagnostics.unsubstituted_variables {
            out.push(make_resource_diagnostic(
                "E1029",
                &format!("Found an embedded parameter '{}' outside of an 'Fn::Sub' at {}", s.value, s.path),
                m,
                name,
                &s.path,
                Some("Wrap the string with Fn::Sub"),
            ));
        }
    }

    {
        let schema_metadata = ctx.cached_data.schema_metadata_catalog();
        for (name, res) in &m.resources {
            if let Some(type_meta) = schema_metadata.get(&res.resource_type) {
                for (prop, constraints) in &type_meta.property_constraints {
                    let is_string = type_meta.property_types.get(prop).map(|t| t == "string").unwrap_or(false);
                    let max_len = constraints.max_length.or_else(|| {
                        if is_string { constraints.maximum.as_ref().and_then(|v| v.as_u64()) } else { None }
                    });
                    let min_len = constraints.min_length.or_else(|| {
                        if is_string { constraints.minimum.as_ref().and_then(|v| v.as_u64()) } else { None }
                    });
                    if max_len.is_none() && min_len.is_none() {
                        continue;
                    }
                    let path = format!("Properties.{}", prop);
                    // Only reported when the constraint is broken whichever
                    // value the deployment picks: the shortest possibility
                    // still too long, or the longest still too short. A value
                    // the template states literally is checked against the
                    // constraint by schema validation instead, and a value with
                    // any unknown possibility yields no bounds at all.
                    if let Some((shortest, longest)) = m.estimated_string_length_bounds(name, &path) {
                        if let Some(max) = max_len
                            && shortest as u64 > max
                        {
                            out.push(make_resource_diagnostic(
                                "W9006",
                                &format!("String length {} exceeds maximum {} for property '{}'", shortest, max, prop),
                                m,
                                name,
                                &path,
                                None,
                            ));
                        }
                        if let Some(min) = min_len
                            && (longest as u64) < min
                        {
                            out.push(make_resource_diagnostic(
                                "W9006",
                                &format!("String length {} is below minimum {} for property '{}'", longest, min, prop),
                                m,
                                name,
                                &path,
                                None,
                            ));
                        }
                    }
                }
            }
        }
    }

    for name in m.resources_of_type("AWS::Lambda::EventSourceMapping") {
        if let Some(target) = m.follow_ref(name, "Properties.EventSourceArn")
            && let Some(target_res) = m.resources.get(target as &str)
            && target_res.resource_type == "AWS::SQS::Queue"
        {
            let is_fifo = resolve_concrete(m, target, "Properties.FifoQueue")
                .is_some_and(|v| scalar_eq(&v, &serde_json::Value::Bool(true)));
            if is_fifo
                && let Some(batch) =
                    resolve_concrete(m, name, "Properties.BatchSize").as_ref().and_then(coerce_to_integer)
                && batch > 10
            {
                out.push(make_resource_diagnostic(
                    "E3705",
                    &format!("BatchSize {} exceeds maximum of 10 for SQS FIFO queue event source", batch),
                    m,
                    name,
                    "Properties.BatchSize",
                    None,
                ));
            }
        }
    }

    for name in m.resources_of_type("AWS::RDS::DBInstance") {
        if let Some(cluster_name) = m.follow_ref(name, "Properties.DBClusterIdentifier")
            && let (Some(serde_json::Value::String(inst_engine)), Some(serde_json::Value::String(cluster_engine))) =
                (resolve_concrete(m, name, "Properties.Engine"), resolve_concrete(m, cluster_name, "Properties.Engine"))
            && inst_engine != cluster_engine
        {
            let mut diag = make_resource_diagnostic(
                "E3707",
                &format!("DBInstance Engine '{}' does not match DBCluster Engine '{}'", inst_engine, cluster_engine),
                m,
                name,
                "Properties.Engine",
                None,
            );
            let cluster_span = m.resource_span(cluster_name, "Properties.Engine");
            diag.related_resources.get_or_insert_with(Vec::new).push(RelatedResource {
                resource: Some(ResourceRef {
                    id: Some(cluster_name.to_string()),
                    resource_type: m.resources.get(cluster_name).map(|r| r.resource_type.clone()),
                }),
                location: Some(SourceSpan {
                    start_line: cluster_span.start_line,
                    start_column: cluster_span.start_column,
                    end_line: cluster_span.end_line,
                    end_column: cluster_span.end_column,
                }),
                message: "cluster engine".into(),
            });
            out.push(diag);
        }
    }

    let mut reported_authorizer_types = HashSet::new();
    for name in m.resources_of_type("AWS::ApiGateway::Method") {
        if let Some(auth_id) = m.follow_ref(name, "Properties.AuthorizerId")
            && let (Some(serde_json::Value::String(auth_type)), Some(serde_json::Value::String(authorizer_type))) = (
                resolve_concrete(m, name, "Properties.AuthorizationType"),
                resolve_concrete(m, auth_id, "Properties.Type"),
            )
        {
            let expected = match auth_type.as_str() {
                "CUSTOM" => vec!["TOKEN", "REQUEST"],
                "COGNITO_USER_POOLS" => vec!["COGNITO_USER_POOLS"],
                _ => vec![],
            };
            if !expected.is_empty() && !expected.contains(&authorizer_type.as_str()) {
                let message = format!("'{}' is not one of {}", authorizer_type, render_str_list(&expected));
                if reported_authorizer_types.insert((auth_id, message.clone())) {
                    out.push(make_resource_diagnostic("E3708", &message, m, auth_id, "Properties.Type", None));
                }
            }
        }
    }

    let mut reported_deployment_rest_apis = HashSet::new();
    for name in m.resources_of_type("AWS::ApiGateway::Stage") {
        // The check applies only when the Stage references a Deployment that
        // resolves to a resource.
        let Some(deployment_name) = m.follow_ref(name, "Properties.DeploymentId") else {
            continue;
        };
        // A Deployment's RestApiId must match the Stage's RestApiId; a mismatch
        // fails deployment. Compare by identity first (a `Ref` and a `GetAtt` of
        // the same RestApi are equal), else by authored value. The finding is
        // anchored on the Deployment's RestApiId and renders the Stage's own
        // authored RestApiId as "<value> was expected".
        if rest_api_ids_conflict(m, name, deployment_name) {
            let expected = authored_form(m, name, "Properties.RestApiId")
                .map(|v| render_value(&v))
                .unwrap_or_else(|| "null".to_string());
            if !reported_deployment_rest_apis.insert((deployment_name, expected.clone())) {
                continue;
            }
            out.push(make_resource_diagnostic(
                "E3698",
                &format!("{} was expected", expected),
                m,
                deployment_name,
                "Properties.RestApiId",
                None,
            ));
        }
    }

    let mut reported_authorizer_rest_apis = HashSet::new();
    for name in m.resources_of_type("AWS::ApiGateway::Method") {
        // The check applies only when the Method references an Authorizer that
        // resolves to a resource (a Ref/GetAtt to an Authorizer) - a Method whose
        // AuthorizerId is a literal or opaque function has no in-template
        // Authorizer to compare against.
        let Some(authorizer_name) = m.follow_ref(name, "Properties.AuthorizerId") else {
            continue;
        };
        // A Method and the Authorizer it references must reference the same
        // RestApi; a mismatch fails deployment. Compare by identity: two values
        // that follow to the same resource match even when authored differently
        // (e.g. `Ref` vs `GetAtt` of the same RestApi resolve to one API), and
        // otherwise the raw authored values must be structurally equal.
        if rest_api_ids_conflict(m, name, authorizer_name) {
            // The finding is anchored on the Authorizer's RestApiId and renders
            // the Method's own authored RestApiId as "<value> was expected".
            let expected = authored_form(m, name, "Properties.RestApiId")
                .map(|v| render_value(&v))
                .unwrap_or_else(|| "null".to_string());
            if !reported_authorizer_rest_apis.insert((authorizer_name, expected.clone())) {
                continue;
            }
            out.push(make_resource_diagnostic(
                "E3699",
                &format!("{} was expected", expected),
                m,
                authorizer_name,
                "Properties.RestApiId",
                None,
            ));
        }
    }

    for name in m.resources_of_type("AWS::AutoScaling::AutoScalingGroup") {
        // MinSize/MaxSize are typically authored as strings ('10'), which
        // CloudFormation coerces to numbers; compare on the coerced integers so
        // string forms are checked too. Anchor the finding at MaxSize and render
        // it as the constraint that is violated (the max is below the minimum).
        let min_raw = resolve_concrete(m, name, "Properties.MinSize");
        let max_raw = resolve_concrete(m, name, "Properties.MaxSize");
        if let (Some(min_raw), Some(max_raw)) = (min_raw.as_ref(), max_raw.as_ref())
            && let (Some(min_val), Some(max_val)) = (coerce_to_integer(min_raw), coerce_to_integer(max_raw))
            && min_val > max_val
        {
            out.push(make_resource_diagnostic(
                "E3706",
                &format!("{} is less than the minimum of {}", render_value(max_raw), min_val),
                m,
                name,
                "Properties.MaxSize",
                None,
            ));
        }
    }

    for name in m.resources_of_type("AWS::ElasticLoadBalancingV2::Listener") {
        if let Some(serde_json::Value::String(proto)) = resolve_concrete(m, name, "Properties.Protocol")
            && ctx.cached_data.load_balancer_v2_certificate_protocols.contains(&proto)
            && !m.has_property(name, "Properties.Certificates")
        {
            out.push(make_resource_diagnostic(
                "E3676",
                &format!("{} listener requires Certificates", proto),
                m,
                name,
                "Properties.Certificates",
                None,
            ));
        }
    }

    for name in m.resources_of_type("AWS::ElasticLoadBalancing::LoadBalancer") {
        if let Some(listeners) = resolved_list_items(m, name, "Properties.Listeners") {
            for (i, listener) in listeners.iter().enumerate() {
                let proto = listener.get("Protocol").and_then(|p| p.as_str()).unwrap_or("");
                if ctx.cached_data.classic_load_balancer_certificate_protocols.contains(proto)
                    && listener.get("SSLCertificateId").is_none()
                {
                    out.push(make_resource_diagnostic(
                        "E3679",
                        &format!("{} listener requires SSLCertificateId", proto),
                        m,
                        name,
                        &format!("Properties.Listeners.{}", i),
                        None,
                    ));
                }
            }
        }
    }

    for name in m.resources_of_type("AWS::Lambda::Function") {
        if let Some(serde_json::Value::Object(env_vars)) = resolve_concrete(m, name, "Properties.Environment.Variables")
        {
            for key in env_vars.keys() {
                if ctx.cached_data.lambda_reserved_environment_keys.contains(key) {
                    out.push(make_resource_diagnostic(
                        "E3663",
                        &format!("Environment variable '{}' is a Lambda reserved key", key),
                        m,
                        name,
                        "Properties.Environment.Variables",
                        None,
                    ));
                }
            }
        }
    }

    for name in m.resources_of_type("AWS::Lambda::Function") {
        if resolve_concrete(m, name, "Properties.PackageType").as_ref().and_then(|v| v.as_str()) == Some("Image") {
            // A container-image function must not set Handler, Runtime, or Layers.
            // Report this once with a fixed message, anchored at the first
            // offending property present (schema order), no matter how many are
            // set - so collapse to a single diagnostic. Presence is keyed on the
            // property being SET (key-presence), not on it resolving to a concrete
            // value - so an excluded property whose value is an unresolved
            // Ref/intrinsic still anchors the finding.
            let props = m.resources.get(name.as_str()).map(|r| &r.properties);
            if let Some(first_excluded) = ctx
                .cached_data
                .lambda_image_excluded_properties
                .iter()
                .find(|excluded| props.map(|p| p.contains_key(excluded.as_str())).unwrap_or(false))
            {
                out.push(make_resource_diagnostic(
                    "E3685",
                    "Container image functions cannot specify Handler, Runtime, or Layers properties",
                    m,
                    name,
                    &format!("Properties.{}", first_excluded),
                    None,
                ));
            }
        }
    }

    for name in m.resources_of_type("AWS::ApiGateway::RestApi") {
        let has_body = m.has_property(name, "Properties.Body") || m.has_property(name, "Properties.BodyS3Location");
        if !has_body && !m.has_property(name, "Properties.Name") {
            out.push(make_resource_diagnostic(
                "E3660",
                "'Name' is required when 'Body' or 'BodyS3Location' is not provided",
                m,
                name,
                "Properties.Name",
                None,
            ));
        }
    }

    // E3671: an EBS block device mapping's Iops must satisfy the per-VolumeType
    // rules. io1/io2 require Iops and bound it (io1 100..=64000, io2
    // 100..=256000); gp3 does not require Iops but bounds it (3000..=16000).
    // This applies to the `BlockDeviceMappings[*].Ebs` blocks of instances and
    // launch configurations only: launch templates and spot fleets are checked
    // at launch time, so their mappings are the warning the schema validator
    // reports from the reviewed extension, and a standalone AWS::EC2::Volume
    // has its Iops rules enforced by the resource schema directly.
    let emit_ebs_iops = |name: &str, bdm_path: &str, ebs: &serde_json::Value, out: &mut Vec<Diagnostic>| {
        let Some(vtype) = ebs.get("VolumeType").and_then(|v| v.as_str()) else {
            return;
        };
        // (required, min, max) per volume type; None => no Iops constraints.
        let bounds = match vtype {
            "io1" => Some((true, 100i64, 64000i64)),
            "io2" => Some((true, 100, 256000)),
            "gp3" => Some((false, 3000, 16000)),
            _ => None,
        };
        let Some((required, min, max)) = bounds else {
            return;
        };
        let iops_path = format!("{}.Ebs.Iops", bdm_path);
        // The numeric bounds only apply to a literal Iops. An Iops supplied via a
        // parameter Ref (whose default happens to be out of range) or another
        // intrinsic is not flagged - the parameter default is not folded into the
        // bound check. The required-when-absent check still holds regardless,
        // since absence is unambiguous.
        let iops_is_literal = !m.is_from_parameter(name, &iops_path) && !m.is_from_intrinsic(name, &iops_path);
        match ebs.get("Iops").and_then(coerce_to_integer) {
            None => {
                if required {
                    out.push(make_resource_diagnostic(
                        "E3671",
                        &format!("'Iops' is a required property when 'VolumeType' has a value of '{}'", vtype),
                        m,
                        name,
                        &iops_path,
                        None,
                    ));
                }
            }
            Some(iops) if iops_is_literal && iops < min => {
                out.push(make_resource_diagnostic(
                    "E3671",
                    &format!("{} is less than the minimum of {}", iops, min),
                    m,
                    name,
                    &iops_path,
                    None,
                ));
            }
            Some(iops) if iops_is_literal && iops > max => {
                out.push(make_resource_diagnostic(
                    "E3671",
                    &format!("{} is greater than the maximum of {}", iops, max),
                    m,
                    name,
                    &iops_path,
                    None,
                ));
            }
            Some(_) => {}
        }
    };
    for rpp in &ctx.cached_data.rule_tables.ebs_iops_property_paths {
        if !EBS_IOPS_ERROR_RESOURCE_TYPES.contains(&rpp.resource_type.as_str()) || wildcard_count(rpp) != 1 {
            continue;
        }
        let prefix = property_path_prefix(rpp);
        for name in m.resources_of_type(&rpp.resource_type) {
            for (bdm_path, ebs) in ebs_block_device_mappings(m, name, &prefix) {
                emit_ebs_iops(name, &bdm_path, &ebs, &mut out);
            }
        }
    }

    // AZ_PATHS lists some resource types more than once (a type with multiple AZ
    // paths); `hardcoded_az::find` already scans all of a type's paths, so visit
    // each distinct type once to avoid emitting duplicate findings.
    let mut az_types_seen = HashSet::new();
    for (rtype, _) in hardcoded_az::AZ_PATHS {
        if !az_types_seen.insert(*rtype) {
            continue;
        }
        for name in m.resources_of_type(rtype) {
            for az in hardcoded_az::find(m, name, rtype) {
                out.push(make_resource_diagnostic("W3010", &hardcoded_az::message(&az.zone), m, name, &az.path, None));
            }
        }
    }

    // Instance type enum validation per region. With no region configured the
    // value is validated against the union of all regions (flagged only when
    // invalid everywhere); with a region set, that one region - see
    // `template_model::region_enums`.
    {
        let region = ctx.region.as_deref();
        let enum_checks: &[(&str, &str, &str, &str)] = &[
            ("E3628", "AWS::EC2::Instance", "Properties.InstanceType", "data/aws_ec2_instance_instancetype_enum"),
            (
                "E3641",
                "AWS::GameLift::Fleet",
                "Properties.EC2InstanceType",
                "data/aws_gamelift_fleet_ec2instancetype_enum",
            ),
            (
                "E3675",
                "AWS::EMR::InstanceTypeConfig",
                "Properties.InstanceType",
                "data/aws_emr_cluster_instancetypeconfig_instancetype_enum",
            ),
            (
                "E3617",
                "AWS::ManagedBlockchain::Node",
                "Properties.NodeConfiguration.InstanceType",
                "data/aws_managedblockchain_node_nodeconfiguration_instancetype_enum",
            ),
            (
                "E3620",
                "AWS::DocDB::DBInstance",
                "Properties.DBInstanceClass",
                "data/aws_docdb_dbinstance_dbinstanceclass_enum",
            ),
            ("E3621", "AWS::AppStream::Fleet", "Properties.InstanceType", "data/aws_appstream_fleet_instancetype_enum"),
            (
                "E3647",
                "AWS::ElastiCache::CacheCluster",
                "Properties.CacheNodeType",
                "data/aws_elasticache_cachecluster_cachenodetype_enum",
            ),
            ("E3672", "AWS::DAX::Cluster", "Properties.NodeType", "data/aws_dax_cluster_nodetype_enum"),
            (
                "E3635",
                "AWS::Neptune::DBInstance",
                "Properties.DBInstanceClass",
                "data/aws_neptune_dbinstance_dbinstanceclass_enum",
            ),
            ("E3667", "AWS::Redshift::Cluster", "Properties.NodeType", "data/aws_redshift_cluster_nodetype_enum"),
            (
                "E3640",
                "AWS::SageMaker::DataQualityJobDefinition",
                "Properties.JobResources.ClusterConfig.InstanceType",
                "data/aws_sagemaker_processing_instancetype_enum",
            ),
            (
                "E3640",
                "AWS::SageMaker::ModelBiasJobDefinition",
                "Properties.JobResources.ClusterConfig.InstanceType",
                "data/aws_sagemaker_processing_instancetype_enum",
            ),
            (
                "E3640",
                "AWS::SageMaker::ModelExplainabilityJobDefinition",
                "Properties.JobResources.ClusterConfig.InstanceType",
                "data/aws_sagemaker_processing_instancetype_enum",
            ),
            (
                "E3640",
                "AWS::SageMaker::ModelQualityJobDefinition",
                "Properties.JobResources.ClusterConfig.InstanceType",
                "data/aws_sagemaker_processing_instancetype_enum",
            ),
            (
                "E3640",
                "AWS::SageMaker::MonitoringSchedule",
                "Properties.MonitoringScheduleConfig.MonitoringJobDefinition.MonitoringResources.ClusterConfig.InstanceType",
                "data/aws_sagemaker_processing_instancetype_enum",
            ),
            (
                "E3652",
                "AWS::Elasticsearch::Domain",
                "Properties.ElasticsearchClusterConfig.InstanceType",
                "data/aws_elasticsearch_domain_elasticsearchclusterconfig_instancetype_enum",
            ),
            (
                "E3653",
                "AWS::OpenSearchService::Domain",
                "Properties.ClusterConfig.InstanceType",
                "data/aws_opensearchservice_domain_clusterconfig_instancetype_enum",
            ),
        ];
        for &(rule_id, rtype, prop_path, enum_key) in enum_checks {
            let resources = m.resources_of_type(rtype);
            if resources.is_empty() {
                continue;
            }
            let Some(allowed) = region_flat_allowed(&ctx.cached_data.enum_data, enum_key, region) else {
                continue;
            };
            for name in resources {
                if let Some(val) = resolve_enum_string(m, name, prop_path)
                    && !allowed.contains(val.as_str())
                {
                    out.push(make_resource_diagnostic(
                        rule_id,
                        &region_enums::flat_invalid_message(&val, region),
                        m,
                        name,
                        prop_path,
                        None,
                    ));
                }
            }
        }

        let wildcard_enum_checks: &[(&str, &str, &str, &str, &str)] = &[
            (
                "E3642",
                "AWS::SageMaker::InferenceExperiment",
                "Properties.ModelVariants.{}.InfrastructureConfig.RealTimeInferenceConfig.InstanceType",
                "Properties.ModelVariants.InfrastructureConfig.RealTimeInferenceConfig.InstanceType",
                "data/aws_sagemaker_hosting_instancetype_enum",
            ),
            (
                "E3643",
                "AWS::SageMaker::ModelPackage",
                "Properties.ValidationSpecification.ValidationProfiles.{}.TransformJobDefinition.TransformResources.InstanceType",
                "Properties.ValidationSpecification.ValidationProfiles.TransformJobDefinition.TransformResources.InstanceType",
                "data/aws_sagemaker_transform_instancetype_enum",
            ),
            (
                "E3644",
                "AWS::SageMaker::Cluster",
                "Properties.InstanceGroups.{}.InstanceType",
                "Properties.InstanceGroups.InstanceType",
                "data/aws_sagemaker_cluster_instancetype_enum",
            ),
            (
                "E3644",
                "AWS::SageMaker::Cluster",
                "Properties.RestrictedInstanceGroups.{}.InstanceType",
                "Properties.RestrictedInstanceGroups.InstanceType",
                "data/aws_sagemaker_cluster_instancetype_enum",
            ),
        ];
        for &(rule_id, rtype, wildcard_path, report_path, enum_key) in wildcard_enum_checks {
            let resources = m.resources_of_type(rtype);
            if resources.is_empty() {
                continue;
            }
            let Some(allowed) = region_flat_allowed(&ctx.cached_data.enum_data, enum_key, region) else {
                continue;
            };
            for name in resources {
                let mut reported = HashSet::new();
                for val in resolve_concrete_strings(m, name, wildcard_path) {
                    if allowed.contains(val.as_str()) || !reported.insert(val.clone()) {
                        continue;
                    }
                    out.push(make_resource_diagnostic(
                        rule_id,
                        &region_enums::flat_invalid_message(&val, region),
                        m,
                        name,
                        report_path,
                        None,
                    ));
                }
            }
        }

        if let Some(region_map) =
            region_map_for_key(&ctx.cached_data.enum_data, "data/aws_rds_dbinstance_dbinstanceclass_enum")
        {
            // The RDS document is a conditional schema: each allOf branch's
            // `if.required` consts (Engine/LicenseModel) select which
            // `then.enum` of instance classes applies. Every branch whose consts
            // match applies, so the class must be in ALL matching branches'
            // enums (the intersection); a dynamic or unmatched Engine leaves no
            // matching branch and is not validated. The Engine value is matched
            // case-insensitively for DBInstance (the Engine value is lowercased
            // before evaluating this schema). With no region configured the class
            // is validated against the union of all regions.
            out.extend(rds_instance_class_scenario_diagnostics(
                m,
                region_map,
                region,
                "E3025",
                "AWS::RDS::DBInstance",
                "DBInstanceClass",
                true,
            ));
        }

        // RDS DBCluster DBClusterInstanceClass uses a conditional schema keyed
        // on Engine, but Engine is not lowercased for DBCluster, so match the
        // const case-sensitively.
        if let Some(region_map) =
            region_map_for_key(&ctx.cached_data.enum_data, "data/aws_rds_dbcluster_dbclusterinstanceclass_enum")
        {
            out.extend(rds_instance_class_scenario_diagnostics(
                m,
                region_map,
                region,
                "E3694",
                "AWS::RDS::DBCluster",
                "DBClusterInstanceClass",
                false,
            ));
        }

        let amazonmq_brokers = m.resources_of_type("AWS::AmazonMQ::Broker");
        if !amazonmq_brokers.is_empty()
            && let Some(allowed) =
                region_flat_allowed(&ctx.cached_data.enum_data, "data/aws_amazonmq_broker_instancetype_enum", region)
        {
            for name in amazonmq_brokers {
                if let Some(val) = resolve_enum_string(m, name, "Properties.HostInstanceType")
                    && !allowed.contains(val.as_str())
                {
                    out.push(make_resource_diagnostic(
                        "E3670",
                        &region_enums::flat_invalid_message(&val, region),
                        m,
                        name,
                        "Properties.HostInstanceType",
                        None,
                    ));
                }
            }
        }

        let emr_instance_fleets = m.resources_of_type("AWS::EMR::InstanceFleetConfig");
        if !emr_instance_fleets.is_empty()
            && let Some(allowed) = region_flat_allowed(
                &ctx.cached_data.enum_data,
                "data/aws_emr_cluster_instancetypeconfig_instancetype_enum",
                region,
            )
        {
            for name in emr_instance_fleets {
                if let Some(val) = resolve_enum_string(m, name, "Properties.InstanceType")
                    && !allowed.contains(val.as_str())
                {
                    out.push(make_resource_diagnostic(
                        "E3675",
                        &region_enums::flat_invalid_message(&val, region),
                        m,
                        name,
                        "Properties.InstanceType",
                        None,
                    ));
                }
            }
        }
    }

    for name in m.resources_of_type("AWS::ElasticLoadBalancingV2::LoadBalancer") {
        if !alb_is_application_type(m, name) {
            continue;
        }
        for (subnet_property, message) in ALB_SUBNET_MINIMUM_MESSAGES {
            let path = format!("Properties.{}", subnet_property);
            if resolved_item_count(m, name, &path).is_some_and(|count| count < ALB_MINIMUM_SUBNETS) {
                out.push(make_resource_diagnostic("E3680", message, m, name, &path, None));
            }
        }
    }

    for name in m.resources_of_type("AWS::RDS::DBCluster") {
        if let Some(path) = dbcluster_monitoring_mismatch_path(m, name) {
            out.push(make_resource_diagnostic("E3689", DBCLUSTER_MONITORING_MESSAGE, m, name, path, None));
        }
    }

    for name in m.resources_of_type("AWS::ApiGateway::Stage") {
        let Some(settings) = resolved_list_items(m, name, "Properties.MethodSettings") else {
            continue;
        };
        for (idx, setting) in settings.iter().enumerate() {
            if !stage_method_setting_configures_something(setting) {
                continue;
            }
            if let Some(resource_path) = setting.get("ResourcePath").and_then(|v| v.as_str())
                && !resource_path.starts_with('/')
            {
                out.push(make_resource_diagnostic(
                    "E3723",
                    &format!(
                        "ResourcePath '{}' must start with '/' when a method setting is configured",
                        resource_path
                    ),
                    m,
                    name,
                    &format!("Properties.MethodSettings.{}.ResourcePath", idx),
                    None,
                ));
            }
        }
    }

    for name in m.resources_of_type("AWS::Route53::RecordSet") {
        if let (Some(serde_json::Value::String(rec_name)), Some(serde_json::Value::String(hz_name))) =
            (resolve_concrete(m, name, "Properties.Name"), resolve_concrete(m, name, "Properties.HostedZoneName"))
        {
            let trimmed_rec = rec_name.trim_end_matches('.');
            let trimmed_hz = hz_name.trim_end_matches('.');
            if trimmed_rec != trimmed_hz && !rec_name.ends_with(&*hz_name) && !trimmed_rec.ends_with(trimmed_hz) {
                out.push(make_resource_diagnostic(
                    "E3041",
                    &format!("RecordSet Name '{}' is not a subdomain of HostedZoneName '{}'", rec_name, hz_name),
                    m,
                    name,
                    "Properties.Name",
                    None,
                ));
            }
        }
    }

    for name in m.resources_of_type("AWS::Backup::BackupPlan") {
        if let Some(serde_json::Value::Array(rules)) = resolve_concrete(m, name, "Properties.BackupPlan.BackupPlanRule")
        {
            for rule in &rules {
                if let Some(lifecycle) = rule.get("Lifecycle") {
                    let move_days = lifecycle.get("MoveToColdStorageAfterDays").and_then(|v| v.as_i64());
                    let delete_days = lifecycle.get("DeleteAfterDays").and_then(|v| v.as_i64());
                    if let (Some(m_d), Some(d_d)) = (move_days, delete_days)
                        && m_d >= d_d
                    {
                        out.push(make_resource_diagnostic(
                            "E3504",
                            &format!(
                                "MoveToColdStorageAfterDays ({}) must be less than DeleteAfterDays ({})",
                                m_d, d_d
                            ),
                            m,
                            name,
                            "Properties.BackupPlanRule",
                            None,
                        ));
                    }
                }
            }
        }
    }

    // IAM ManagedPolicy - Statement should have Resource when Action is present
    for name in m.resources_of_type("AWS::IAM::ManagedPolicy") {
        if let Some(doc) = resolve_concrete(m, name, "Properties.PolicyDocument")
            && let Some(stmts) = doc.get("Statement").and_then(|s| s.as_array())
        {
            for stmt in stmts {
                if !stmt.is_object() {
                    continue;
                }
                if stmt.get("Action").is_some() && stmt.get("Resource").is_none() && stmt.get("NotResource").is_none() {
                    out.push(make_resource_diagnostic(
                        "W3037",
                        "IAM policy statement has Action but no Resource",
                        m,
                        name,
                        "Properties.PolicyDocument",
                        None,
                    ));
                }
            }
        }
    }

    // A mis-cased property name is already reported as an unknown property
    // (F3002, "Additional properties are not allowed"). A separate casing
    // diagnostic under E3011 would be a false positive, since E3011 enforces a
    // name-length limit rather than a casing check, so it is not emitted.

    // Route53 RecordSet validation
    for name in m.resources_of_type("AWS::Route53::RecordSet") {
        let identity_scenarios = m.resolve_properties_scenarios_projected(name, &["HostedZoneName", "Name", "Type"]);
        for (properties, conditions) in identity_scenarios.iter() {
            if !scenario_is_reachable(m, name, conditions) {
                continue;
            }
            let Some(serde_json::Value::String(record_type)) = scenario_property_json(properties, "Type") else {
                continue;
            };
            if record_type == "CNAME"
                && let (Some(serde_json::Value::String(record_name)), Some(serde_json::Value::String(hosted_zone_name))) =
                    (scenario_property_json(properties, "Name"), scenario_property_json(properties, "HostedZoneName"))
                && record_name.trim_end_matches('.') == hosted_zone_name.trim_end_matches('.')
            {
                let property_path = "Properties.Name";
                let source_path = scenario_source_path_or_effective(m, name, property_path, conditions);
                out.push(make_resource_diagnostic_at_source(
                    "E3023",
                    &format!(
                        "CNAME record Name '{}' must not match HostedZoneName '{}' exactly",
                        record_name, hosted_zone_name
                    ),
                    m,
                    name,
                    property_path,
                    &source_path,
                    None,
                ));
            }
        }

        let type_scenarios = m.resolve_scenarios_json_shared(name, "Properties.Type");
        let member_scenarios = m.resolve_list_member_scenarios_shared(name, "Properties.ResourceRecords");
        push_route53_record_member_diagnostics(
            &mut out,
            m,
            name,
            &HashMap::new(),
            type_scenarios.as_slice(),
            member_scenarios.as_slice(),
            "Properties.ResourceRecords",
        );
    }

    // RecordSetGroup - validate records within RecordSets[]
    for name in m.resources_of_type("AWS::Route53::RecordSetGroup") {
        let record_set_scenarios = m.resolve_list_member_scenarios_shared(name, "Properties.RecordSets");
        for record_set_scenario in record_set_scenarios.iter() {
            if !resolved_to_route53_scenario_json(&record_set_scenario.value).is_object() {
                continue;
            }
            let type_path = format!("Properties.RecordSets.{}.Type", record_set_scenario.index);
            let records_path = format!("Properties.RecordSets.{}.ResourceRecords", record_set_scenario.index);
            let type_scenarios = m.resolve_scenarios_json_shared(name, &type_path);
            let member_scenarios = m.resolve_list_member_scenarios_shared(name, &records_path);
            push_route53_record_member_diagnostics(
                &mut out,
                m,
                name,
                &record_set_scenario.conditions,
                type_scenarios.as_slice(),
                member_scenarios.as_slice(),
                &records_path,
            );
        }
    }

    // ElastiCache Redis replication group failover
    for name in m.resources_of_type("AWS::ElastiCache::ReplicationGroup") {
        if resolve_concrete(m, name, "Properties.Engine").as_ref().and_then(|v| v.as_str()) == Some("redis") {
            // NumCacheClusters is ignored when NumNodeGroups is specified
            if m.has_property(name, "Properties.NumNodeGroups") {
                continue;
            }
            if let Some(num) = resolve_concrete(m, name, "Properties.NumCacheClusters").and_then(|v| v.as_i64())
                && num > 1
            {
                let failover_rv = m
                    .resolve_deep(name, "Properties.AutomaticFailoverEnabled")
                    .or_else(|| m.resolve(name, "Properties.AutomaticFailoverEnabled").cloned());
                let is_definitely_not_true = match &failover_rv {
                    None => true,
                    Some(ResolvedValue::Concrete { value: v }) => v.as_bool() != Some(true),
                    _ => false,
                };
                if is_definitely_not_true {
                    out.push(make_resource_diagnostic(
                        "E3026",
                        "AutomaticFailoverEnabled must be true when NumCacheClusters > 1 and Engine is 'redis'",
                        m,
                        name,
                        "Properties.AutomaticFailoverEnabled",
                        None,
                    ));
                }
            }
        }
    }

    // Events Rule ScheduleExpression validation: a value that is invalid service-side (e.g. a plural
    // unit with value 1, a non-integer value, or a cron pinning both day fields) is caught here. A
    // value built from a parameter or intrinsic is only known at deploy time, so it is skipped -
    // validating the pre-resolution literal would flag a value the service never sees.
    for name in m.resources_of_type("AWS::Events::Rule") {
        let path = "Properties.ScheduleExpression";
        if m.is_from_parameter(name, path) || m.is_from_intrinsic(name, path) {
            continue;
        }
        if let Some(serde_json::Value::String(val)) = resolve_concrete(m, name, path) {
            for message in schedule_expression_errors(&val) {
                out.push(make_resource_diagnostic("E3027", &message, m, name, path, None));
            }
        }
    }

    // Route53 RecordSet Alias validation
    for name in m.resources_of_type("AWS::Route53::RecordSet") {
        let alias_ttl_scenarios = m.resolve_properties_scenarios_projected(name, &["AliasTarget", "TTL"]);
        let has_alias_ttl_conflict = alias_ttl_scenarios.iter().any(|(properties, conditions)| {
            scenario_is_reachable(m, name, conditions)
                && scenario_has_effective_property(properties, "AliasTarget")
                && scenario_has_effective_property(properties, "TTL")
        });
        if has_alias_ttl_conflict {
            out.push(make_resource_diagnostic(
                "E3029",
                "TTL must not be set when AliasTarget is specified",
                m,
                name,
                "Properties.TTL",
                None,
            ));
        }

        let alias_type_scenarios = m.resolve_properties_scenarios_projected(name, &["AliasTarget", "Type"]);
        let invalid_alias_types: BTreeSet<String> = alias_type_scenarios
            .iter()
            .filter_map(|(properties, conditions)| {
                if !scenario_is_reachable(m, name, conditions)
                    || !scenario_has_effective_property(properties, "AliasTarget")
                {
                    return None;
                }
                let record_type = scenario_property_json(properties, "Type")?;
                let record_type = record_type.as_str()?;
                matches!(record_type, "NS" | "SOA").then(|| record_type.to_string())
            })
            .collect();
        for record_type in invalid_alias_types {
            out.push(make_resource_diagnostic(
                "E3029",
                &format!("AliasTarget cannot be used with record type '{}'", record_type),
                m,
                name,
                "Properties.AliasTarget",
                None,
            ));
        }
    }

    // RDS DBInstance class validation by Engine/EngineVersion
    if let Some(rds_data) = ctx
        .cached_data
        .enum_data
        .get("data/aws_rds_dbinstance_db_instance_class")
        .and_then(|v| v.as_object())
        .and_then(|o| o.values().next())
        .and_then(|v| v.get("allOf"))
        .and_then(|v| v.as_array())
    {
        for name in m.resources_of_type("AWS::RDS::DBInstance") {
            let engine = resolve_concrete(m, name, "Properties.Engine")
                .and_then(|v| if let serde_json::Value::String(s) = v { Some(s) } else { None });
            let engine_ver = resolve_concrete(m, name, "Properties.EngineVersion").as_ref().and_then(coerce_to_string);
            let db_class = resolve_concrete(m, name, "Properties.DBInstanceClass")
                .and_then(|v| if let serde_json::Value::String(s) = v { Some(s) } else { None });
            if let (Some(eng), Some(ver), Some(cls)) = (engine, engine_ver, db_class) {
                for entry in rds_data {
                    let cond = match entry.get("if").and_then(|v| v.get("properties")) {
                        Some(p) => p,
                        None => continue,
                    };
                    let eng_match = cond
                        .get("Engine")
                        .and_then(|e| e.get("const"))
                        .and_then(|c| c.as_str())
                        .map(|c| c == eng)
                        .unwrap_or(false);
                    if !eng_match {
                        continue;
                    }
                    let ver_match = cond
                        .get("EngineVersion")
                        .and_then(|e| e.get("pattern"))
                        .and_then(|p| p.as_str())
                        .and_then(|p| regex::Regex::new(p).ok())
                        .map(|re| re.is_match(&ver))
                        .unwrap_or(false);
                    if !ver_match {
                        continue;
                    }
                    if let Some(allowed) = entry
                        .get("then")
                        .and_then(|t| t.get("properties"))
                        .and_then(|p| p.get("DBInstanceClass"))
                        .and_then(|d| d.get("enum"))
                        .and_then(|e| e.as_array())
                    {
                        let allowed_set: HashSet<&str> = allowed.iter().filter_map(|v| v.as_str()).collect();
                        if !allowed_set.contains(cls.as_str()) {
                            out.push(make_resource_diagnostic(
                                "E3062",
                                &format!(
                                    "DBInstanceClass '{}' is not valid for Engine '{}' EngineVersion '{}'",
                                    cls, eng, ver
                                ),
                                m,
                                name,
                                "Properties.DBInstanceClass",
                                None,
                            ));
                        }
                    }
                    break;
                }
            }
        }
    }

    // Warns on properties that only work with `aws cloudformation package`. The
    // parent property (e.g. Code, Content, TemplateURL) is checked as a string;
    // if its value is a string not starting with s3:// or https://, it warns.
    // SAM templates are excluded entirely.
    if !m.transforms.iter().any(|t| t == TRANSFORM_SERVERLESS) {
        for rpp in &ctx.cached_data.rule_tables.package_property_paths {
            let path = full_property_path(rpp);
            for name in m.resources_of_type(&rpp.resource_type) {
                // Only string literals are inspected here; a value wrapped in
                // an intrinsic (Fn::Join/Fn::Sub building an S3 URL) resolves
                // at deploy time and is left alone, so skip intrinsic-sourced
                // values.
                if m.is_from_intrinsic(name, &path) {
                    continue;
                }
                if let Some(serde_json::Value::String(val)) = resolve_concrete(m, name, &path) {
                    if val.starts_with("s3://") || val.starts_with("https://") {
                        continue;
                    }
                    out.push(make_resource_diagnostic(
                        "W3002",
                        "This code may only work with 'package' cli command",
                        m,
                        name,
                        &path,
                        None,
                    ));
                }
            }
        }
    }

    // API Gateway mixing inline definitions with related resources
    {
        let apigw_resource_types = &ctx.cached_data.rule_tables.api_gateway_mixing_resource_types;
        let mut rest_api_refs: HashMap<String, Vec<String>> = HashMap::new();
        for rtype in apigw_resource_types {
            for name in m.resources_of_type(rtype) {
                if let Some(api_id) = m.follow_ref(name, "Properties.RestApiId") {
                    rest_api_refs.entry(api_id.to_string()).or_default().push(name.to_string());
                }
            }
        }
        for (api_id, referrers) in &rest_api_refs {
            let Some(api) = m.resources.get(api_id) else {
                continue;
            };
            for property in ["Body", "BodyS3Location"] {
                if !api.properties.contains_key(property) {
                    continue;
                }
                for referrer in referrers {
                    let resource_type = &m.resources[referrer].resource_type;
                    out.push(make_resource_diagnostic(
                        "W3660",
                        &format!(
                            "Defining '{property}' with a relation to resource '{referrer}' of type '{resource_type}' may result in drift and orphaned resources"
                        ),
                        m,
                        api_id,
                        &format!("Properties.{property}"),
                        None,
                    ));
                }
            }
        }
    }

    // Lambda Permission Principal/SourceArn consistency
    for name in m.resources_of_type("AWS::Lambda::Permission") {
        if let Some(serde_json::Value::String(principal)) = resolve_concrete(m, name, "Properties.Principal")
            && let Some(target) = m.follow_ref(name, "Properties.SourceArn")
            && let Some(target_res) = m.resources.get(target)
        {
            match principal.as_str() {
                "sns.amazonaws.com" if target_res.resource_type != "AWS::SNS::Topic" => {
                    out.push(make_resource_diagnostic(
                                "W3664",
                                &format!(
                                    "SourceArn references '{}' (type '{}') but Principal 'sns.amazonaws.com' expects an SNS Topic",
                                    target, target_res.resource_type
                                ),
                                m, name, "Properties.SourceArn", None,
                            ));
                }
                "s3.amazonaws.com" if target_res.resource_type != "AWS::S3::Bucket" => {
                    out.push(make_resource_diagnostic(
                                "W3664",
                                &format!(
                                    "SourceArn references '{}' (type '{}') but Principal 's3.amazonaws.com' expects an S3 Bucket",
                                    target, target_res.resource_type
                                ),
                                m, name, "Properties.SourceArn", None,
                            ));
                }
                _ => {}
            }
        }
    }

    // EBS Iops silently ignored for certain volume types
    {
        let iops_ignored_types = &ctx.cached_data.rule_tables.ebs_iops_ignored_volume_types;
        let iops_ignored_refs: Vec<&str> = iops_ignored_types.iter().map(|s| s.as_str()).collect();
        for rpp in &ctx.cached_data.rule_tables.ebs_iops_property_paths {
            let wc_count = wildcard_count(rpp);
            if wc_count == 1 {
                let prefix = property_path_prefix(rpp);
                for name in m.resources_of_type(&rpp.resource_type) {
                    if let Some(serde_json::Value::Array(bdms)) = resolve_concrete(m, name, &prefix) {
                        check_bdm_iops_ignored(&mut out, m, name, &bdms, &prefix, "W3671", &iops_ignored_refs);
                    }
                }
            } else if wc_count == 2 {
                // SpotFleet-style double-wildcard
                let Some(first_wc) = rpp.segments.iter().position(|s| matches!(s, PathSegment::Wildcard)) else {
                    continue;
                };
                let outer_prefix: String = rpp.segments[..first_wc]
                    .iter()
                    .filter_map(|s| match s {
                        PathSegment::Literal(l) => Some(l.as_str()),
                        _ => None,
                    })
                    .collect::<Vec<_>>()
                    .join(".");
                let Some(second_wc) = rpp.segments.iter().rposition(|s| matches!(s, PathSegment::Wildcard)) else {
                    continue;
                };
                let middle_segments: String = rpp.segments[first_wc + 1..second_wc]
                    .iter()
                    .filter_map(|s| match s {
                        PathSegment::Literal(l) => Some(l.as_str()),
                        _ => None,
                    })
                    .collect::<Vec<_>>()
                    .join(".");
                for name in m.resources_of_type(&rpp.resource_type) {
                    if let Some(serde_json::Value::Array(specs)) = resolve_concrete(m, name, &outer_prefix) {
                        for (si, spec) in specs.iter().enumerate() {
                            let bdms_val = if middle_segments.is_empty() {
                                Some(spec)
                            } else {
                                navigate_json_path(spec, &middle_segments)
                            };
                            if let Some(serde_json::Value::Array(bdms)) = bdms_val {
                                let base = format!("{}.{}.{}", outer_prefix, si, middle_segments);
                                check_bdm_iops_ignored(&mut out, m, name, bdms, &base, "W3671", &iops_ignored_refs);
                            }
                        }
                    }
                }
            }
        }
    }

    // RDS DBCluster - SnapshotIdentifier makes MasterUsername ignored
    for name in m.resources_of_type("AWS::RDS::DBCluster") {
        if m.has_property(name, "Properties.SnapshotIdentifier") && m.has_property(name, "Properties.MasterUsername") {
            out.push(make_resource_diagnostic(
                "W3688",
                "MasterUsername is ignored when SnapshotIdentifier is present",
                m,
                name,
                "Properties.MasterUsername",
                None,
            ));
        }
    }

    // RDS DBCluster - SourceDBClusterIdentifier makes several properties ignored
    for name in m.resources_of_type("AWS::RDS::DBCluster") {
        if m.has_property(name, "Properties.SourceDBClusterIdentifier") {
            for ignored in &["MasterUserPassword", "MasterUsername", "StorageEncrypted"] {
                if m.has_property(name, &format!("Properties.{}", ignored)) {
                    out.push(make_resource_diagnostic(
                        "W3689",
                        &format!("'{}' is ignored when SourceDBClusterIdentifier is present", ignored),
                        m,
                        name,
                        &format!("Properties.{}", ignored),
                        None,
                    ));
                }
            }
        }
    }

    // RDS DBCluster - Aurora serverless ignores PerformanceInsights properties
    for name in m.resources_of_type("AWS::RDS::DBCluster") {
        let engine = resolve_concrete(m, name, "Properties.Engine")
            .and_then(|v| if let serde_json::Value::String(s) = v { Some(s) } else { None });
        let engine_mode = resolve_concrete(m, name, "Properties.EngineMode")
            .and_then(|v| if let serde_json::Value::String(s) = v { Some(s) } else { None });
        if let (Some(eng), Some(mode)) = (engine, engine_mode)
            && (eng == "aurora-mysql" || eng == "aurora-postgresql")
            && mode == "serverless"
        {
            for ignored in
                &["PerformanceInsightsEnabled", "PerformanceInsightsKmsKeyId", "PerformanceInsightsRetentionPeriod"]
            {
                if m.has_property(name, &format!("Properties.{}", ignored)) {
                    out.push(make_resource_diagnostic(
                        "W3693",
                        &format!("'{}' is ignored when EngineMode is 'serverless'", ignored),
                        m,
                        name,
                        &format!("Properties.{}", ignored),
                        None,
                    ));
                }
            }
        }
    }

    // SNS Subscription Protocol/Endpoint consistency
    for name in m.resources_of_type("AWS::SNS::Subscription") {
        if let Some(serde_json::Value::String(protocol)) = resolve_concrete(m, name, "Properties.Protocol")
            && let Some(target) = m.follow_ref(name, "Properties.Endpoint")
            && let Some(target_res) = m.resources.get(target)
        {
            match protocol.as_str() {
                "sqs" if target_res.resource_type != "AWS::SQS::Queue" => {
                    out.push(make_resource_diagnostic(
                        "W3694",
                        &format!(
                            "Endpoint references '{}' (type '{}') but Protocol 'sqs' expects an SQS Queue",
                            target, target_res.resource_type
                        ),
                        m,
                        name,
                        "Properties.Endpoint",
                        None,
                    ));
                }
                "lambda" if !SNS_LAMBDA_ENDPOINT_RESOURCE_TYPES.contains(&target_res.resource_type.as_str()) => {
                    out.push(make_resource_diagnostic(
                        "W3694",
                        &format!(
                            "Endpoint references '{}' (type '{}') but Protocol 'lambda' expects a Lambda Function",
                            target, target_res.resource_type
                        ),
                        m,
                        name,
                        "Properties.Endpoint",
                        None,
                    ));
                }
                _ => {}
            }
        }
    }

    // VirtualName ignored when Ebs is specified in block device mappings
    {
        for rpp in &ctx.cached_data.rule_tables.ebs_iops_property_paths {
            let wc_count = wildcard_count(rpp);
            if wc_count == 1 {
                let prefix = property_path_prefix(rpp);
                for name in m.resources_of_type(&rpp.resource_type) {
                    // Concrete resolution handles the common non-conditional case.
                    if let Some(serde_json::Value::Array(bdms)) = resolve_concrete(m, name, &prefix) {
                        check_bdm_virtualname_ignored(&mut out, m, name, &bdms, &prefix);
                    } else {
                        // Fall back to conditional branch traversal for the
                        // virtual-name-ignored check only
                        let bdm_arrays = resolve_all_json(m, name, &prefix);
                        for bdms_val in &bdm_arrays {
                            if let serde_json::Value::Array(bdms) = bdms_val {
                                for (i, bdm) in bdms.iter().enumerate() {
                                    if let Some(vname) = bdm.get("VirtualName").and_then(|v| v.as_str())
                                        && bdm.get("Ebs").is_none()
                                        && !EPHEMERAL_RE.is_match(vname)
                                    {
                                        out.push(make_resource_diagnostic(
                                                "E3715",
                                                &format!("'{}' is not a valid ephemeral device name. Expected format is 'ephemeralN' where N is 0-23", vname),
                                                m, name,
                                                &format!("{}.{}.VirtualName", prefix, i),
                                                None,
                                            ));
                                    }
                                }
                            }
                        }
                    }
                }
            } else if wc_count == 2 {
                // SpotFleet-style double-wildcard
                let Some(first_wc) = rpp.segments.iter().position(|s| matches!(s, PathSegment::Wildcard)) else {
                    continue;
                };
                let outer_prefix: String = rpp.segments[..first_wc]
                    .iter()
                    .filter_map(|s| match s {
                        PathSegment::Literal(l) => Some(l.as_str()),
                        _ => None,
                    })
                    .collect::<Vec<_>>()
                    .join(".");
                let Some(second_wc) = rpp.segments.iter().rposition(|s| matches!(s, PathSegment::Wildcard)) else {
                    continue;
                };
                let middle_segments: String = rpp.segments[first_wc + 1..second_wc]
                    .iter()
                    .filter_map(|s| match s {
                        PathSegment::Literal(l) => Some(l.as_str()),
                        _ => None,
                    })
                    .collect::<Vec<_>>()
                    .join(".");
                for name in m.resources_of_type(&rpp.resource_type) {
                    if let Some(serde_json::Value::Array(specs)) = resolve_concrete(m, name, &outer_prefix) {
                        for (si, spec) in specs.iter().enumerate() {
                            let bdms_val = if middle_segments.is_empty() {
                                spec.as_array()
                            } else {
                                navigate_json_path(spec, &middle_segments).and_then(|v| v.as_array())
                            };
                            if let Some(bdms) = bdms_val {
                                check_bdm_virtualname_ignored(
                                    &mut out,
                                    m,
                                    name,
                                    bdms,
                                    &format!("{}.{}.{}", outer_prefix, si, middle_segments),
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    // Validate ECS Fargate tasks have required properties and values.
    // Each property scenario is paired with a compatible Fargate scenario so
    // values from mutually exclusive EC2 deployments cannot create findings.
    {
        let supported_log_drivers = &ctx.cached_data.fargate_supported_log_drivers;
        let supported_log_drivers_rendered = render_str_list(supported_log_drivers);
        let supported_log_driver_fix = &ctx.cached_data.fargate_supported_log_driver_fix;

        for name in m.resources_of_type("AWS::ECS::TaskDefinition") {
            let fargate_scenarios = fargate_condition_scenarios(m, name);
            if fargate_scenarios.is_empty() {
                continue;
            }

            let property_can_be_missing = |property_name: &str| {
                m.resolve_properties_scenarios_projected(name, &[property_name]).iter().any(
                    |(properties, conditions)| {
                        !scenario_has_effective_property(properties, property_name)
                            && scenario_overlaps_any(m, name, conditions, &fargate_scenarios)
                    },
                )
            };

            let network_mode_scenarios = m.resolve_scenarios_json(name, "Properties.NetworkMode");
            let network_mode_can_be_missing = property_can_be_missing("NetworkMode");
            if network_mode_can_be_missing {
                out.push(make_resource_diagnostic(
                    "E3048",
                    "Fargate requires NetworkMode to be specified as 'awsvpc'",
                    m,
                    name,
                    KEY_PROPERTIES,
                    Some("Set NetworkMode to 'awsvpc'"),
                ));
            }
            let mut invalid_network_modes = HashSet::new();
            for (value, conditions) in &network_mode_scenarios {
                if let Some(network_mode) = value.as_str()
                    && network_mode != "awsvpc"
                    && scenario_overlaps_any(m, name, conditions, &fargate_scenarios)
                    && invalid_network_modes.insert(network_mode.to_string())
                {
                    out.push(make_resource_diagnostic(
                        "E3048",
                        &format!("Fargate requires NetworkMode 'awsvpc', got '{}'", network_mode),
                        m,
                        name,
                        "Properties.NetworkMode",
                        Some("Set NetworkMode to 'awsvpc'"),
                    ));
                }
            }

            let cpu_scenarios = m.resolve_scenarios_json(name, "Properties.Cpu");
            let cpu_can_be_missing = property_can_be_missing("Cpu");
            if cpu_can_be_missing {
                out.push(make_resource_diagnostic(
                    "E3048",
                    "Fargate requires Cpu to be specified",
                    m,
                    name,
                    KEY_PROPERTIES,
                    Some("Set Cpu to a valid Fargate value (256, 512, 1024, 2048, 4096, 8192, 16384, or 32768)"),
                ));
            }
            let mut invalid_cpu_values = HashSet::new();
            for (value, conditions) in &cpu_scenarios {
                if scenario_overlaps_any(m, name, conditions, &fargate_scenarios)
                    && matches!(cpu_is_offered(value), Some(false))
                {
                    let rendered = render_value(value);
                    if invalid_cpu_values.insert(rendered.clone()) {
                        out.push(make_resource_diagnostic(
                            "E3048",
                            &format!(
                                "Fargate Cpu value {} is not valid. Valid sizes are {} CPU units or {} vCPU.",
                                rendered,
                                render_str_list(CPU_UNIT_LABELS),
                                render_str_list(VCPU_SIZES.iter().map(|(label, _)| *label)),
                            ),
                            m,
                            name,
                            "Properties.Cpu",
                            Some("Use a valid Fargate Cpu size in CPU units or vCPU"),
                        ));
                    }
                }
            }

            let memory_can_be_missing = property_can_be_missing("Memory");
            if memory_can_be_missing {
                out.push(make_resource_diagnostic(
                    "E3048",
                    "Fargate requires Memory to be specified",
                    m,
                    name,
                    KEY_PROPERTIES,
                    Some("Set Memory to a valid Fargate value"),
                ));
            }

            let placement_is_unsupported = m
                .resolve_properties_scenarios_projected(name, &["PlacementConstraints"])
                .iter()
                .any(|(properties, conditions)| {
                    scenario_has_effective_property(properties, "PlacementConstraints")
                        && scenario_overlaps_any(m, name, conditions, &fargate_scenarios)
                });
            if placement_is_unsupported {
                out.push(make_resource_diagnostic(
                    "E3048",
                    "Fargate does not support PlacementConstraints",
                    m,
                    name,
                    "Properties.PlacementConstraints",
                    Some("Remove PlacementConstraints for Fargate tasks"),
                ));
            }

            // Expanding the whole list preserves both condition branches even
            // when `ContainerDefinitions` itself is wrapped in `Fn::If`; every
            // returned scenario is concrete enough to inspect by index.
            let mut reported_drivers: HashSet<(usize, String)> = HashSet::new();
            for (container_value, container_conditions) in
                m.resolve_scenarios_json(name, "Properties.ContainerDefinitions")
            {
                if !scenario_overlaps_any(m, name, &container_conditions, &fargate_scenarios) {
                    continue;
                }
                let Some(container_definitions) = container_value.as_array() else {
                    continue;
                };
                for (container_index, container_definition) in container_definitions.iter().enumerate() {
                    let Some(driver) = container_definition
                        .get("LogConfiguration")
                        .and_then(|configuration| configuration.get("LogDriver"))
                        .and_then(serde_json::Value::as_str)
                    else {
                        continue;
                    };
                    if supported_log_drivers.iter().any(|supported| supported == driver)
                        || !reported_drivers.insert((container_index, driver.to_string()))
                    {
                        continue;
                    }
                    let driver_path =
                        format!("Properties.ContainerDefinitions.{container_index}.LogConfiguration.LogDriver");
                    out.push(make_resource_diagnostic(
                        "E3048",
                        &format!(
                            "Fargate does not support log driver '{}'. Supported drivers: {}",
                            driver, supported_log_drivers_rendered,
                        ),
                        m,
                        name,
                        &driver_path,
                        Some(supported_log_driver_fix),
                    ));
                }
            }
        }
    }

    out
}

fn check_bdm_iops_ignored(
    out: &mut Vec<Diagnostic>,
    m: &Arc<SemanticModel>,
    name: &str,
    bdms: &[serde_json::Value],
    base_path: &str,
    rule_id: &str,
    ignored_types: &[&str],
) {
    for (i, bdm) in bdms.iter().enumerate() {
        if let Some(ebs) = bdm.get("Ebs")
            && ebs.get("Iops").is_some()
            && let Some(vtype) = ebs.get("VolumeType").and_then(|v| v.as_str())
            && ignored_types.contains(&vtype)
        {
            out.push(make_resource_diagnostic(
                rule_id,
                &format!("Iops is ignored when VolumeType is '{}'", vtype),
                m,
                name,
                &format!("{}.{}.Ebs.Iops", base_path, i),
                None,
            ));
        }
    }
}

static EPHEMERAL_RE: LazyLock<regex::Regex> =
    LazyLock::new(|| regex::Regex::new(r"^ephemeral([0-9]|1[0-9]|2[0-3])$").expect("Invalid EPHEMERAL_RE"));

fn check_bdm_virtualname_ignored(
    out: &mut Vec<Diagnostic>,
    m: &Arc<SemanticModel>,
    name: &str,
    bdms: &[serde_json::Value],
    base_path: &str,
) {
    for (i, bdm) in bdms.iter().enumerate() {
        let has_vname = bdm.get("VirtualName");
        let has_ebs = bdm.get("Ebs").is_some();
        if let Some(vname_val) = has_vname {
            if has_ebs {
                out.push(make_resource_diagnostic(
                    "W3698",
                    "VirtualName is ignored when Ebs is specified",
                    m,
                    name,
                    &format!("{}.{}.VirtualName", base_path, i),
                    None,
                ));
            } else if let Some(vname) = vname_val.as_str()
                && !EPHEMERAL_RE.is_match(vname)
            {
                out.push(make_resource_diagnostic(
                    "E3715",
                    &format!(
                        "'{}' is not a valid ephemeral device name. Expected format is 'ephemeralN' where N is 0-23",
                        vname
                    ),
                    m,
                    name,
                    &format!("{}.{}.VirtualName", base_path, i),
                    None,
                ));
            }
        }
    }
}

/// The inner `{ "<region>": ... }` map of an embedded enum document, reached by
/// unwrapping the single top-level document key. `None` when the key is absent or
/// the shape is unexpected. Both flat and conditional documents share this shape;
/// the region-scoping logic lives in [`template_model::region_enums`].
fn region_map_for_key<'a>(
    enum_data: &'a HashMap<String, serde_json::Value>,
    enum_key: &str,
) -> Option<&'a serde_json::Map<String, serde_json::Value>> {
    enum_data.get(enum_key)?.as_object()?.values().next()?.as_object()
}

/// Allowed instance-type/node-type values from a flat enum document for the
/// effective scope: the single `region` when configured, or the union of all
/// regions when not (`None` region). `None` when the document is absent or has no
/// entry for the effective scope, so the caller skips validation.
fn region_flat_allowed<'a>(
    enum_data: &'a HashMap<String, serde_json::Value>,
    enum_key: &str,
    region: Option<&str>,
) -> Option<HashSet<&'a str>> {
    region_enums::flat_allowed_value_set(region_map_for_key(enum_data, enum_key)?, region)
}

/// The RDS instance-class documents are conditional schemas: each branch's
/// `if.required` consts (Engine/LicenseModel) select which `then.enum` of classes
/// applies, and a class must be in every matching branch's enum. Each alternative
/// of an `Fn::If` around the whole `Properties` is judged with the engine it
/// deploys with and anchored at that alternative. Within an alternative only
/// values written directly are judged: a class or selector chosen by an `Fn::If`
/// of its own, referenced or unknown before deployment leaves no matching branch.
fn rds_instance_class_scenario_diagnostics(
    m: &SemanticModel,
    region_map: &serde_json::Map<String, serde_json::Value>,
    region: Option<&str>,
    rule_id: &str,
    resource_type: &str,
    class_property: &str,
    normalize_engine_case: bool,
) -> Vec<Diagnostic> {
    let class_path = format!("{KEY_PROPERTIES}.{class_property}");
    let projected_properties: Vec<&str> =
        [class_property].into_iter().chain(RDS_INSTANCE_CLASS_SELECTOR_PROPERTIES).collect();
    let mut diagnostics = Vec::new();
    for name in m.resources_of_type(resource_type) {
        for (properties, conditions) in projected_properties_json_scenarios(m, name, &projected_properties) {
            let alternative_string = |property: &str| {
                let value = properties.get(property)?.as_str()?;
                is_authored_in_alternative(m, name, &format!("{KEY_PROPERTIES}.{property}"), &conditions)
                    .then(|| value.to_string())
            };
            let Some(class) = alternative_string(class_property) else {
                continue;
            };
            let Some(mismatch) = region_enums::conditional_enum_mismatch(
                region_map,
                region,
                class_property,
                normalize_engine_case,
                &class,
                alternative_string,
            ) else {
                continue;
            };
            diagnostics.push(make_scenario_diagnostic(
                rule_id,
                &region_enums::conditional_mismatch_message(&class, &mismatch, region),
                m,
                name,
                &class_path,
                conditions,
                None,
            ));
        }
    }
    diagnostics
}

/// The properties the RDS instance-class documents key on besides the class
/// itself; a branch whose consts name one applies only when it resolves.
const RDS_INSTANCE_CLASS_SELECTOR_PROPERTIES: [&str; 2] = ["Engine", "LicenseModel"];

/// Whether the value at `effective_path` is written directly in the `Properties`
/// alternative the deployment `conditions` select, rather than chosen by an
/// `Fn::If` of its own: its source path then still ends in the property name.
fn is_authored_in_alternative(
    m: &SemanticModel,
    resource_id: &str,
    effective_path: &str,
    conditions: &HashMap<String, bool>,
) -> bool {
    let source_path = scenario_source_path_or_effective(m, resource_id, effective_path, conditions);
    source_path.rsplit('.').next() == effective_path.rsplit('.').next()
}

/// A scalar string property value, collapsing an `Fn::If`-wrapped value to its
/// true branch, so the region-scoped enum rules that key on this see the concrete
/// value. `resolve_concrete` alone is `Conditional`-blind and would silently skip
/// `Fn::If`-wrapped values.
fn resolve_enum_string(m: &SemanticModel, rid: &str, path: &str) -> Option<String> {
    let resolved = m.resolve_deep(rid, path).or_else(|| m.resolve(rid, path).cloned())?;
    match resolved_to_json_best_effort(&resolved) {
        serde_json::Value::String(s) => Some(s),
        _ => None,
    }
}

fn resolve_concrete_strings(m: &SemanticModel, rid: &str, path: &str) -> Vec<String> {
    let Some(resolved) = m.resolve_deep(rid, path).or_else(|| m.resolve(rid, path).cloned()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    collect_concrete_strings(&resolved, &mut out);
    out
}

fn collect_concrete_strings(value: &ResolvedValue, out: &mut Vec<String>) {
    match value {
        ResolvedValue::Concrete { value: v } => {
            if let Some(s) = v.0.as_str() {
                out.push(s.to_string());
            }
        }
        ResolvedValue::Enum { variants } => {
            for variant in variants {
                collect_concrete_strings(variant, out);
            }
        }
        ResolvedValue::List { items } => {
            for item in items {
                collect_concrete_strings(item, out);
            }
        }
        ResolvedValue::Conditional { if_true, if_false, .. } => {
            collect_concrete_strings(if_true, out);
            collect_concrete_strings(if_false, out);
        }
        _ => {}
    }
}

/// First scalar (string/number/bool) value that repeats in the array, formatted
/// the way the diagnostic renders it. Non-scalar items and nulls are ignored -
/// only repeated primitives are advisory.
fn first_duplicate_scalar(items: &[serde_json::Value]) -> Option<String> {
    let mut seen = HashSet::new();
    for item in items {
        if item.is_null() || item.is_array() || item.is_object() {
            continue;
        }
        let key = item.to_string();
        if !seen.insert(key) {
            return Some(item.to_string());
        }
    }
    None
}

fn resolved_to_json_best_effort(rv: &ResolvedValue) -> serde_json::Value {
    match rv {
        ResolvedValue::Concrete { value: v } => v.0.clone(),
        ResolvedValue::List { items } => {
            serde_json::Value::Array(items.iter().map(resolved_to_json_best_effort).collect())
        }
        ResolvedValue::Map { entries } => {
            let mut map = serde_json::Map::new();
            for e in entries {
                map.insert(e.key.clone(), resolved_to_json_best_effort(&e.value));
            }
            serde_json::Value::Object(map)
        }
        ResolvedValue::Enum { variants } => {
            for v in variants {
                if let ResolvedValue::Concrete { value: c } = v {
                    return c.0.clone();
                }
            }
            serde_json::Value::Null
        }
        ResolvedValue::Conditional { if_true, .. } => resolved_to_json_best_effort(if_true),
        ResolvedValue::Reference { target, .. } => serde_json::json!({(FN_REF): target}),
        ResolvedValue::Dynamic { .. } | ResolvedValue::TypedDynamic { .. } => serde_json::Value::Null,
    }
}

fn arn_matches_format(resource_arn: &str, format_arn: &str) -> bool {
    // An ARN has up to six colon-delimited parts; a shorter one is padded with
    // "*" wildcards to six, so a truncated ARN
    // (e.g. one missing region/account) still compares rather than being treated
    // as a non-match (which would produce a spurious finding).
    let pad_to_six = |arn: &str| -> Vec<String> {
        let mut parts: Vec<String> = arn.splitn(6, ':').map(str::to_string).collect();
        while parts.len() < 6 {
            parts.push("*".to_string());
        }
        parts
    };
    let r_parts = pad_to_six(resource_arn);
    let f_parts = pad_to_six(format_arn);
    for i in 0..5 {
        if r_parts[i] == "*" {
            continue;
        }
        if matches!(f_parts[i].as_str(), "${Partition}" | "${Region}" | "${Account}") {
            continue;
        }
        if r_parts[i] != f_parts[i] {
            return false;
        }
    }
    if r_parts[5] == "*" {
        return true;
    }
    let delimiter = if f_parts[5].contains(':') {
        ':'
    } else if f_parts[5].contains('/') {
        '/'
    } else {
        return true;
    };
    for (r_seg, f_seg) in r_parts[5].split(delimiter).zip(f_parts[5].split(delimiter)) {
        if r_seg == f_seg {
            continue;
        }
        if r_seg == "*" || r_seg.starts_with('*') || f_seg.is_empty() || f_seg == ".*" {
            return true;
        }
        if r_seg.starts_with(f_seg) && r_seg.contains('*') {
            return true;
        }
        return false;
    }
    true
}

/// The outcome of classifying a statement's `Resource`/`NotResource` entries for
/// the action-format check: the literal ARNs to match against, whether any entry
/// was a function whose ARN is unknowable (so the format check is skipped), and
/// whether the whole statement is exempt (a `*`, a dynamic reference, or a
/// `Ref` to a parameter).
#[derive(Default)]
struct IamResourceClassification {
    resources: Vec<String>,
    using_functions: bool,
    skip_statement: bool,
}

/// Classifies one `Resource`/`NotResource` entry. When `at_top_level` (the entry
/// is the property's scalar value, not a list element), an `Fn::If` is enumerated
/// so every reachable branch contributes - a resource is acceptable if any branch
/// matches. As a list element, an `Fn::If` is instead an opaque function whose
/// ARN is unknowable. A concrete ARN is a match candidate unless it was
/// synthesized by an intrinsic (its real ARN is only known at deploy time); a
/// `*`/dynamic-reference/`Ref`-to-parameter exempts the statement.
fn classify_iam_resource_entry(
    m: &Arc<SemanticModel>,
    name: &str,
    item_path: &str,
    val: &serde_json::Value,
    at_top_level: bool,
    out: &mut IamResourceClassification,
) {
    match val {
        serde_json::Value::String(s) => {
            if s.contains("{{resolve:") || s == "*" {
                out.skip_statement = true;
                return;
            }
            if m.is_from_intrinsic(name, item_path) {
                out.using_functions = true;
            } else {
                out.resources.push(s.clone());
            }
        }
        serde_json::Value::Array(arr) => {
            // A scalar `Fn::If` branch may itself be a list of ARNs; classify
            // each element as a (non-top-level) entry.
            for (i, v) in arr.iter().enumerate() {
                classify_iam_resource_entry(m, name, &format!("{}.{}", item_path, i), v, false, out);
                if out.skip_statement {
                    return;
                }
            }
        }
        serde_json::Value::Object(obj) => {
            // `Fn::If` survives preserved as `{"Fn::If": [cond, then, else]}`.
            // Enumerate both branches only for a scalar value (mirroring how the
            // reference model descends conditions); an `Fn::If` list element is an
            // opaque function.
            if at_top_level
                && let Some(serde_json::Value::Array(branches)) = obj.get(FN_IF)
                && branches.len() == 3
            {
                classify_iam_resource_entry(m, name, &format!("{}.{}.1", item_path, FN_IF), &branches[1], true, out);
                if out.skip_statement {
                    return;
                }
                classify_iam_resource_entry(m, name, &format!("{}.{}.2", item_path, FN_IF), &branches[2], true, out);
                return;
            }
            if let Some(ref_target) = obj.get(FN_REF).and_then(|v| v.as_str())
                && m.parameters.contains_key(ref_target)
            {
                out.skip_statement = true;
                return;
            }
            out.using_functions = true;
        }
        serde_json::Value::Null => {
            out.using_functions = true;
        }
        _ => {}
    }
}

fn check_iam_action_resources(
    out: &mut Vec<Diagnostic>,
    m: &Arc<SemanticModel>,
    name: &str,
    doc: &serde_json::Value,
    patterns: &HashMap<String, Vec<String>>,
) {
    let stmts = match doc.get("Statement").and_then(|s| s.as_array()) {
        Some(s) => s,
        None => return,
    };
    for (stmt_idx, stmt) in stmts.iter().enumerate() {
        if !stmt.is_object() {
            continue;
        }
        let mut classification = IamResourceClassification::default();

        for key in &["Resource", "NotResource"] {
            let field = match stmt.get(*key) {
                Some(v) => v,
                None => continue,
            };
            // A scalar field is anchored at `...<key>`; array elements at
            // `...<key>.<index>`. A scalar field value may be an `Fn::If` whose
            // branches are enumerated (`at_top_level`); a list element that is an
            // `Fn::If` is instead treated as an opaque function.
            let items: Vec<(String, &serde_json::Value, bool)> = match field {
                serde_json::Value::Array(arr) => arr
                    .iter()
                    .enumerate()
                    .map(|(i, v)| (format!("Properties.PolicyDocument.Statement.{}.{}.{}", stmt_idx, key, i), v, false))
                    .collect(),
                other => vec![(format!("Properties.PolicyDocument.Statement.{}.{}", stmt_idx, key), other, true)],
            };
            for (item_path, val, at_top_level) in items {
                classify_iam_resource_entry(m, name, &item_path, val, at_top_level, &mut classification);
                if classification.skip_statement {
                    break;
                }
            }
            if classification.skip_statement {
                break;
            }
        }
        if classification.skip_statement {
            continue;
        }
        let using_functions = classification.using_functions;
        let all_resources: Vec<&str> = classification.resources.iter().map(String::as_str).collect();

        let actions: Vec<&str> = match stmt.get("Action") {
            Some(serde_json::Value::String(s)) => vec![s.as_str()],
            Some(serde_json::Value::Array(arr)) => arr.iter().filter_map(|v| v.as_str()).collect(),
            _ => continue,
        };
        for action in &actions {
            if action.contains('*') || action.contains('?') || !action.contains(':') {
                continue;
            }
            let key = action.to_lowercase();
            let Some(candidate_formats) = patterns.get(&key) else {
                continue;
            };
            if using_functions {
                continue;
            }
            let matched = candidate_formats.iter().any(|fmt| all_resources.iter().any(|r| arn_matches_format(r, fmt)));
            if !matched {
                let formats_display =
                    candidate_formats.iter().map(|s| format!("'{}'", s)).collect::<Vec<_>>().join(", ");
                let resource_field = if stmt.get("Resource").is_some() { "Resource" } else { "NotResource" };
                out.push(make_resource_diagnostic(
                    "I3510",
                    &format!("action '{}' requires a resource of [{}]", action, formats_display),
                    m,
                    name,
                    &format!("Properties.PolicyDocument.Statement.{}.{}", stmt_idx, resource_field),
                    None,
                ));
            }
        }
    }
}

fn check_dynamic_ref_spaces(
    out: &mut Vec<Diagnostic>,
    m: &Arc<SemanticModel>,
    name: &str,
    path: &str,
    val: &ResolvedValue,
) {
    match val {
        ResolvedValue::Concrete { value: v } => {
            if let Some(s) = v.as_str() {
                // Detect strings that look like dynamic reference attempts but have spaces
                // that prevent CloudFormation from resolving them.
                // Valid: {{resolve:ssm:...}}  Invalid: {{ resolve:ssm:...}}
                if s.contains("resolve:") && s.contains("{{") && s.contains("}}") {
                    // Has a valid dynamic ref - no warning needed
                    if s.contains("{{resolve:") {
                        return;
                    }
                    // Looks like a dynamic ref attempt with spaces
                    out.push(make_resource_diagnostic(
                    "W1053",
                    &format!(
                        "'{}' has spaces and will not be resolved as a dynamic reference. Remove spaces from '{{{{resolve:...}}}}'",
                        s
                    ),
                    m,
                    name,
                    path,
                    Some("Remove spaces from the dynamic reference"),
                ));
                }
            }
        }
        ResolvedValue::List { items } => {
            for (i, item) in items.iter().enumerate() {
                check_dynamic_ref_spaces(out, m, name, &format!("{}.{}", path, i), item);
            }
        }
        ResolvedValue::Map { entries } => {
            for e in entries {
                check_dynamic_ref_spaces(out, m, name, &format!("{}.{}", path, e.key), &e.value);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordered_port_range_protocol_tcp_udp_names_any_case() {
        for proto in ["tcp", "TCP", "Tcp", "udp", "UDP"] {
            let value = serde_json::Value::String(proto.to_string());
            assert!(sg_protocol_has_ordered_port_range(Some(&value)), "{} should have an ordered port range", proto);
        }
    }

    #[test]
    fn ordered_port_range_protocol_tcp_udp_numbers() {
        for proto in [serde_json::json!(6), serde_json::json!(17), serde_json::json!("6"), serde_json::json!("17")] {
            assert!(sg_protocol_has_ordered_port_range(Some(&proto)), "{} should have an ordered port range", proto);
        }
    }

    #[test]
    fn ordered_port_range_protocol_rejects_icmp_type_code_protocols() {
        for proto in [
            serde_json::json!("icmp"),
            serde_json::json!("ICMP"),
            serde_json::json!("icmpv6"),
            serde_json::json!(1),
            serde_json::json!("1"),
            serde_json::json!(58),
            serde_json::json!("58"),
        ] {
            assert!(!sg_protocol_has_ordered_port_range(Some(&proto)), "{} carries ICMP type/code, not a range", proto);
        }
    }

    #[test]
    fn ordered_port_range_protocol_rejects_all_protocols_wildcard_and_unknown() {
        for proto in [serde_json::json!("-1"), serde_json::json!(-1), serde_json::json!("esp"), serde_json::json!(50)] {
            assert!(!sg_protocol_has_ordered_port_range(Some(&proto)), "{} ignores ports, no ordering applies", proto);
        }
    }

    #[test]
    fn ordered_port_range_protocol_rejects_missing_or_unresolved_protocol() {
        assert!(!sg_protocol_has_ordered_port_range(None), "absent protocol should not have an ordered port range");
        let unresolved_ref = serde_json::json!({"Ref": "ProtocolParam"});
        assert!(
            !sg_protocol_has_ordered_port_range(Some(&unresolved_ref)),
            "unresolved protocol should not have an ordered port range"
        );
    }

    #[test]
    fn ports_are_meaningful_for_icmpv6_in_every_spelling() {
        for proto in [
            serde_json::json!("icmpv6"),
            serde_json::json!("ICMPv6"),
            serde_json::json!("ICMPV6"),
            serde_json::json!("58"),
            serde_json::json!(58),
        ] {
            assert!(
                !sg_protocol_ignores_ports(Some(&proto)),
                "{} carries an ICMP type/code, ports are not ignored",
                proto
            );
        }
    }

    #[test]
    fn ports_are_optional_for_icmpv6_but_required_for_tcp_udp_icmp() {
        for proto in
            [serde_json::json!("icmpv6"), serde_json::json!("ICMPv6"), serde_json::json!("58"), serde_json::json!(58)]
        {
            assert!(!sg_protocol_requires_ports(Some(&proto)), "{} may omit its type/code", proto);
        }
        for proto in [
            serde_json::json!("tcp"),
            serde_json::json!("UDP"),
            serde_json::json!("icmp"),
            serde_json::json!("6"),
            serde_json::json!(17),
            serde_json::json!(1),
        ] {
            assert!(sg_protocol_requires_ports(Some(&proto)), "{} must state its ports", proto);
        }
    }

    #[test]
    fn ports_are_ignored_for_wildcard_and_other_protocols_only() {
        for proto in [serde_json::json!("-1"), serde_json::json!(-1), serde_json::json!("esp"), serde_json::json!(50)] {
            assert!(sg_protocol_ignores_ports(Some(&proto)), "{} allows every port, so a range is ignored", proto);
        }
        for proto in
            [serde_json::json!("tcp"), serde_json::json!("ICMP"), serde_json::json!(6), serde_json::json!("17")]
        {
            assert!(!sg_protocol_ignores_ports(Some(&proto)), "{} uses its ports", proto);
        }
    }

    #[test]
    fn unresolved_protocol_neither_requires_nor_ignores_ports() {
        let unresolved_ref = serde_json::json!({"Ref": "ProtocolParam"});
        assert!(!sg_protocol_requires_ports(None));
        assert!(!sg_protocol_ignores_ports(None));
        assert!(!sg_protocol_requires_ports(Some(&unresolved_ref)));
        assert!(!sg_protocol_ignores_ports(Some(&unresolved_ref)));
    }

    #[test]
    fn cidr_strict_valid_network() {
        assert!(is_valid_cidr_strict("10.0.0.0/16"));
    }

    #[test]
    fn cidr_strict_invalid_host_bits() {
        assert!(!is_valid_cidr_strict("10.0.0.1/16"));
    }

    #[test]
    fn cidr_strict_invalid_format() {
        assert!(!is_valid_cidr_strict("not-a-cidr"));
    }

    #[test]
    fn cidr_strict_slash_32_any_host() {
        assert!(is_valid_cidr_strict("192.168.1.1/32"));
    }

    #[test]
    fn arn_matches_exact() {
        assert!(arn_matches_format("arn:aws:s3:::my-bucket", "arn:aws:s3:::my-bucket"));
    }

    #[test]
    fn arn_matches_resource_wildcard() {
        assert!(arn_matches_format("arn:*:s3:::my-bucket", "arn:${Partition}:s3:::my-bucket"));
    }

    #[test]
    fn arn_matches_placeholder_partition() {
        assert!(arn_matches_format("arn:aws:iam::123456:user/test", "arn:${Partition}:iam::${Account}:user/.*"));
    }

    #[test]
    fn arn_matches_resource_star_sixth() {
        assert!(arn_matches_format("arn:aws:s3:::*", "arn:${Partition}:s3:::.*"));
    }

    #[test]
    fn arn_no_match_different_service() {
        assert!(!arn_matches_format("arn:aws:ec2:::instance", "arn:${Partition}:s3:::.*"));
    }

    #[test]
    fn arn_short_is_padded_with_wildcards() {
        // A resource ARN with fewer than six parts is padded with "*", so the
        // missing service/region/account are treated as wildcards on the
        // resource side and the ARN still matches a format.
        assert!(arn_matches_format("arn:aws", "arn:aws:s3:::*"));
    }

    #[test]
    fn arn_short_still_rejects_service_mismatch() {
        // Padding does not mask a concrete mismatch in a present part.
        assert!(!arn_matches_format("arn:aws:ec2", "arn:aws:s3:::*"));
    }

    #[test]
    fn event_source_starting_position_rules_report_only_the_invalid_conditional_world() {
        let template = serde_json::json!({
            "Parameters": { "SourceKind": { "Type": "String" } },
            "Conditions": {
                "ReadsStream": { "Fn::Equals": [{ "Ref": "SourceKind" }, "stream"] }
            },
            "Resources": {
                "ConditionalMapping": {
                    "Type": "AWS::Lambda::EventSourceMapping",
                    "Properties": {
                        "FunctionName": "orders",
                        "EventSourceArn": {
                            "Fn::If": [
                                "ReadsStream",
                                "arn:aws:kinesis:us-east-1:123456789012:stream/orders",
                                "arn:aws:sqs:us-east-1:123456789012:orders"
                            ]
                        },
                        "StartingPosition": {
                            "Fn::If": ["ReadsStream", { "Ref": "AWS::NoValue" }, "LATEST"]
                        }
                    }
                }
            }
        });
        let model = SemanticModel::from_bytes(template.to_string().as_bytes()).expect("template parses");

        let stream_diagnostics = event_source_mapping_stream_starting_position_diagnostics(&model);
        let queue_diagnostics = event_source_mapping_queue_starting_position_diagnostics(&model);

        assert_eq!(stream_diagnostics.len(), 1, "the stream branch lacks StartingPosition: {stream_diagnostics:?}");
        assert_eq!(stream_diagnostics[0].rule_id, "E3633");
        assert_eq!(stream_diagnostics[0].condition_scenario, Some(HashMap::from([("ReadsStream".to_string(), true)])));
        assert_eq!(queue_diagnostics.len(), 1, "the queue branch sets StartingPosition: {queue_diagnostics:?}");
        assert_eq!(queue_diagnostics[0].rule_id, "E3634");
        assert_eq!(queue_diagnostics[0].condition_scenario, Some(HashMap::from([("ReadsStream".to_string(), false)])));
    }

    #[test]
    fn backup_retention_rule_holds_only_standalone_non_aurora_instances_to_the_maximum() {
        let template = serde_json::json!({
            "Parameters": { "Topology": { "Type": "String" } },
            "Conditions": {
                "JoinsCluster": { "Fn::Equals": [{ "Ref": "Topology" }, "cluster"] }
            },
            "Resources": {
                "StandaloneOverLimit": {
                    "Type": "AWS::RDS::DBInstance",
                    "Properties": { "Engine": "postgres", "BackupRetentionPeriod": "36" }
                },
                "StandaloneAtLimit": {
                    "Type": "AWS::RDS::DBInstance",
                    "Properties": { "Engine": "postgres", "BackupRetentionPeriod": 35 }
                },
                "AuroraMember": {
                    "Type": "AWS::RDS::DBInstance",
                    "Properties": { "Engine": "aurora-mysql", "DBClusterIdentifier": "cluster", "BackupRetentionPeriod": 40 }
                },
                "ReadReplica": {
                    "Type": "AWS::RDS::DBInstance",
                    "Properties": { "Engine": "mysql", "SourceDBInstanceIdentifier": "primary", "BackupRetentionPeriod": 40 }
                },
                "ConditionalMember": {
                    "Type": "AWS::RDS::DBInstance",
                    "Properties": {
                        "Engine": "mysql",
                        "DBClusterIdentifier": { "Fn::If": ["JoinsCluster", "cluster", { "Ref": "AWS::NoValue" }] },
                        "BackupRetentionPeriod": 40
                    }
                }
            }
        });
        let model = SemanticModel::from_bytes(template.to_string().as_bytes()).expect("template parses");

        let diagnostics = db_instance_backup_retention_period_diagnostics(&model);

        let reported: Vec<(&str, Option<&HashMap<String, bool>>)> = diagnostics
            .iter()
            .map(|diagnostic| {
                (
                    diagnostic.entity.as_ref().map(|entity| entity.logical_id.as_str()).unwrap_or_default(),
                    diagnostic.condition_scenario.as_ref(),
                )
            })
            .collect();
        assert_eq!(
            reported,
            [
                ("StandaloneOverLimit", None),
                ("ConditionalMember", Some(&HashMap::from([("JoinsCluster".to_string(), false)]))),
            ],
            "{diagnostics:?}"
        );
        assert!(diagnostics.iter().all(|diagnostic| diagnostic.rule_id == "E3719"), "{diagnostics:?}");
        assert_eq!(diagnostics[0].message, "36 exceeds maximum 35 for a non-Aurora engine");
    }

    #[test]
    fn zip_file_runtime_rule_reports_only_the_world_without_runtime() {
        let template = serde_json::json!({
            "Parameters": { "IncludeRuntime": { "Type": "String" } },
            "Conditions": {
                "HasRuntime": { "Fn::Equals": [{ "Ref": "IncludeRuntime" }, "yes"] }
            },
            "Resources": {
                "ConditionalFunction": {
                    "Type": "AWS::Lambda::Function",
                    "Properties": {
                        "Code": { "ZipFile": "def handler(event, context): return event" },
                        "Runtime": {
                            "Fn::If": ["HasRuntime", "python3.12", { "Ref": "AWS::NoValue" }]
                        }
                    }
                }
            }
        });
        let model = SemanticModel::from_bytes(template.to_string().as_bytes()).expect("template parses");

        let diagnostics = lambda_zip_file_runtime_diagnostics(&model);

        assert_eq!(diagnostics.len(), 1, "only the branch without Runtime is invalid: {diagnostics:?}");
        assert_eq!(diagnostics[0].rule_id, "E3678");
        assert_eq!(diagnostics[0].condition_scenario, Some(HashMap::from([("HasRuntime".to_string(), false)])));
    }

    #[test]
    fn queue_starting_position_supplied_by_unresolved_parameter_is_present() {
        let template = serde_json::json!({
            "Parameters": { "StartingPosition": { "Type": "String" } },
            "Resources": {
                "QueueMapping": {
                    "Type": "AWS::Lambda::EventSourceMapping",
                    "Properties": {
                        "FunctionName": "orders",
                        "EventSourceArn": "arn:aws:sqs:us-east-1:123456789012:orders",
                        "StartingPosition": { "Ref": "StartingPosition" }
                    }
                }
            }
        });
        let model = SemanticModel::from_bytes(template.to_string().as_bytes()).expect("template parses");

        let diagnostics = event_source_mapping_queue_starting_position_diagnostics(&model);

        assert_eq!(diagnostics.len(), 1, "the unresolved parameter still authors StartingPosition: {diagnostics:?}");
        assert_eq!(diagnostics[0].rule_id, "E3634");
        assert_eq!(diagnostics[0].property_path.as_deref(), Some(STARTING_POSITION_PATH));
        assert_eq!(diagnostics[0].condition_scenario, None);
    }

    #[test]
    fn zip_file_supplied_by_dynamic_substitution_is_present() {
        let template = serde_json::json!({
            "Resources": {
                "Bucket": { "Type": "AWS::S3::Bucket" },
                "DynamicFunction": {
                    "Type": "AWS::Lambda::Function",
                    "Properties": {
                        "Code": {
                            "ZipFile": {
                                "Fn::Sub": "def handler(event, context): return '${Bucket}'"
                            }
                        }
                    }
                }
            }
        });
        let model = SemanticModel::from_bytes(template.to_string().as_bytes()).expect("template parses");

        let diagnostics = lambda_zip_file_runtime_diagnostics(&model);

        assert_eq!(diagnostics.len(), 1, "the dynamic substitution still authors Code.ZipFile: {diagnostics:?}");
        assert_eq!(diagnostics[0].rule_id, "E3678");
        assert_eq!(diagnostics[0].property_path.as_deref(), Some(KEY_PROPERTIES));
        assert_eq!(diagnostics[0].condition_scenario, None);
    }

    #[test]
    fn on_demand_throughput_reports_the_first_nonzero_capacity_in_each_deployment() {
        let template = serde_json::json!({
            "Resources": {
                "BothNonzero": {
                    "Type": "AWS::DynamoDB::Table",
                    "Properties": {
                        "BillingMode": "PAY_PER_REQUEST",
                        "ProvisionedThroughput": { "ReadCapacityUnits": 5, "WriteCapacityUnits": 5 }
                    }
                },
                "WriteNonzero": {
                    "Type": "AWS::DynamoDB::Table",
                    "Properties": {
                        "BillingMode": "PAY_PER_REQUEST",
                        "ProvisionedThroughput": { "ReadCapacityUnits": 0, "WriteCapacityUnits": 5 }
                    }
                },
                "BothZero": {
                    "Type": "AWS::DynamoDB::Table",
                    "Properties": {
                        "BillingMode": "PAY_PER_REQUEST",
                        "ProvisionedThroughput": { "ReadCapacityUnits": 0, "WriteCapacityUnits": 0 }
                    }
                }
            }
        });
        let model = SemanticModel::from_bytes(template.to_string().as_bytes()).expect("template parses");

        let diagnostics = dynamodb_on_demand_throughput_diagnostics(&model);
        let findings: BTreeSet<(&str, Option<&str>)> = diagnostics
            .iter()
            .map(|diagnostic| (diagnostic.resource_logical_id().unwrap_or(""), diagnostic.property_path.as_deref()))
            .collect();

        assert_eq!(
            findings,
            BTreeSet::from([
                ("BothNonzero", Some("Properties.ProvisionedThroughput.ReadCapacityUnits")),
                ("WriteNonzero", Some("Properties.ProvisionedThroughput.WriteCapacityUnits")),
            ])
        );
        assert!(diagnostics.iter().all(|diagnostic| diagnostic.message == "0 was expected"));
    }

    #[test]
    fn key_schema_order_reports_each_key_type_in_the_wrong_position() {
        let template = serde_json::json!({
            "Resources": {
                "RangeFirst": {
                    "Type": "AWS::DynamoDB::Table",
                    "Properties": {
                        "KeySchema": [
                            { "AttributeName": "sk", "KeyType": "RANGE" },
                            { "AttributeName": "pk", "KeyType": "HASH" }
                        ]
                    }
                },
                "HashFirst": {
                    "Type": "AWS::DynamoDB::Table",
                    "Properties": {
                        "KeySchema": [
                            { "AttributeName": "pk", "KeyType": "HASH" },
                            { "AttributeName": "sk", "KeyType": "RANGE" }
                        ]
                    }
                }
            }
        });
        let model = SemanticModel::from_bytes(template.to_string().as_bytes()).expect("template parses");

        let diagnostics = dynamodb_key_schema_order_diagnostics(&model);
        let findings: BTreeSet<(Option<&str>, &str)> = diagnostics
            .iter()
            .map(|diagnostic| (diagnostic.property_path.as_deref(), diagnostic.message.as_str()))
            .collect();

        assert_eq!(
            findings,
            BTreeSet::from([
                (Some("Properties.KeySchema.0.KeyType"), "'HASH' was expected"),
                (Some("Properties.KeySchema.1.KeyType"), "'RANGE' was expected"),
            ])
        );
    }

    #[test]
    fn valkey_transit_encryption_is_required_only_in_reachable_valkey_worlds() {
        let template = serde_json::json!({
            "Parameters": { "CacheEngine": { "Type": "String" } },
            "Conditions": {
                "UseValkey": { "Fn::Equals": [{ "Ref": "CacheEngine" }, "valkey"] }
            },
            "Resources": {
                "MissingInValkeyWorld": {
                    "Type": "AWS::ElastiCache::ReplicationGroup",
                    "Properties": {
                        "Engine": { "Fn::If": ["UseValkey", "valkey", "redis"] }
                    }
                },
                "PresentInValkeyWorld": {
                    "Type": "AWS::ElastiCache::ReplicationGroup",
                    "Properties": {
                        "Engine": { "Fn::If": ["UseValkey", "valkey", "redis"] },
                        "TransitEncryptionEnabled": {
                            "Fn::If": ["UseValkey", true, { "Ref": "AWS::NoValue" }]
                        }
                    }
                }
            }
        });
        let model = SemanticModel::from_bytes(template.to_string().as_bytes()).expect("template parses");

        let diagnostics = replication_group_valkey_transit_encryption_diagnostics(&model);

        assert_eq!(diagnostics.len(), 1, "only the missing Valkey world is invalid: {diagnostics:?}");
        assert_eq!(diagnostics[0].resource_logical_id(), Some("MissingInValkeyWorld"));
        assert_eq!(diagnostics[0].rule_id, "E3704");
        assert_eq!(diagnostics[0].condition_scenario, Some(HashMap::from([("UseValkey".to_string(), true)])));
    }

    /// Resource, effective path, sorted condition scenario, and authored start
    /// position of every finding, so a test pins where each reachable branch lands.
    fn scenario_finding_keys(diagnostics: &[Diagnostic]) -> BTreeSet<(&str, &str, Vec<(String, bool)>, (u32, u32))> {
        diagnostics
            .iter()
            .map(|diagnostic| {
                let location = diagnostic.location.as_ref().expect("finding carries a span");
                (
                    diagnostic.resource_logical_id().unwrap_or(""),
                    diagnostic.property_path.as_deref().unwrap_or(""),
                    sorted_scenario_conditions(diagnostic.condition_scenario.as_ref().unwrap_or(&HashMap::new())),
                    (location.start_line, location.start_column),
                )
            })
            .collect()
    }

    fn scenario(conditions: &[(&str, bool)]) -> Vec<(String, bool)> {
        conditions.iter().map(|(condition, value)| (condition.to_string(), *value)).collect()
    }

    const LONG_LAYER_ARN: &str = "arn:aws:lambda:us-east-1:123456789012:layer:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:1";

    #[test]
    fn conditional_layers_list_reports_each_reachable_branch_item_under_its_conditions() {
        let template = format!(
            "Conditions:
  IsProduction: !Equals [!Ref Environment, production]
Parameters:
  Environment: {{Type: String}}
  ExternalLayers: {{Type: CommaDelimitedList}}
Resources:
  LiteralList:
    Type: AWS::Lambda::Function
    Properties:
      Layers:
        - arn:aws:lambda:us-east-1:123456789012:layer:short:1
        - {LONG_LAYER_ARN}
  ListOrNoValue:
    Type: AWS::Lambda::Function
    Properties:
      Layers: !If
        - IsProduction
        - - {LONG_LAYER_ARN}
        - !Ref AWS::NoValue
  ListInBothBranches:
    Type: AWS::Lambda::Function
    Properties:
      Layers: !If
        - IsProduction
        - - arn:aws:lambda:us-east-1:123456789012:layer:short:1
          - {LONG_LAYER_ARN}
        - - {LONG_LAYER_ARN}
  ListOrParameter:
    Type: AWS::Lambda::Function
    Properties:
      Layers: !If [IsProduction, !Ref ExternalLayers, [{LONG_LAYER_ARN}]]
  GatedFunction:
    Type: AWS::Lambda::Function
    Condition: IsProduction
    Properties:
      Layers: !If [IsProduction, [{LONG_LAYER_ARN}], [{LONG_LAYER_ARN}]]
"
        );
        let model = SemanticModel::from_bytes(template.as_bytes()).expect("template parses");

        let diagnostics = lambda_layer_arn_length_diagnostics(&model, None);

        assert!(diagnostics.iter().all(|diagnostic| diagnostic.rule_id == "E3716"), "{diagnostics:?}");
        assert_eq!(
            scenario_finding_keys(&diagnostics),
            BTreeSet::from([
                ("LiteralList", "Properties.Layers.1", scenario(&[]), (12, 11)),
                ("ListOrNoValue", "Properties.Layers.0", scenario(&[("IsProduction", true)]), (18, 13)),
                ("ListInBothBranches", "Properties.Layers.1", scenario(&[("IsProduction", true)]), (26, 13)),
                ("ListInBothBranches", "Properties.Layers.0", scenario(&[("IsProduction", false)]), (27, 13)),
                ("ListOrParameter", "Properties.Layers.0", scenario(&[("IsProduction", false)]), (31, 56)),
                ("GatedFunction", "Properties.Layers.0", scenario(&[("IsProduction", true)]), (36, 35)),
            ])
        );
    }

    #[test]
    fn no_configured_region_uses_the_arn_regions_real_partition_or_the_safe_unknown_limit() {
        assert_eq!(
            lambda_layer_deployment_region_and_limit(
                None,
                "arn:aws-us-gov:lambda:us-east-1:123456789012:layer:example:1"
            ),
            Some(("us-east-1", 188))
        );
        assert_eq!(
            lambda_layer_deployment_region_and_limit(
                None,
                "arn:aws:lambda:future-north-1:123456789012:layer:example:1"
            ),
            Some(("future-north-1", 200))
        );
    }

    #[test]
    fn longest_known_region_sets_the_unknown_region_layer_arn_limit() {
        let longest_known_limit = AWS_REGIONS
            .iter()
            .map(|region| {
                LAMBDA_LAYER_ARN_BASE_LENGTH + partition_for_region(region).chars().count() + region.chars().count()
            })
            .max()
            .expect("the published Region table is non-empty");
        assert_eq!(longest_known_limit, LAMBDA_LAYER_ARN_LONGEST_KNOWN_REGION_LIMIT);
    }

    #[test]
    fn configured_region_measures_every_literal_layer_against_its_own_limit() {
        let layer_name = "a".repeat(143);
        let template = format!(
            "Parameters:
  ExternalLayer: {{Type: String}}
Resources:
  Function:
    Type: AWS::Lambda::Function
    Properties:
      Layers:
        - arn:aws:lambda:us-east-1:123456789012:layer:{layer_name}:1
        - arn:aws-us-gov:lambda:us-gov-west-1:123456789012:layer:{layer_name}:1
        - layer-{layer_name}{layer_name}
        - arn:aws:lambda:us-east-1:123456789012:layer:short:1
        - !Ref ExternalLayer
"
        );
        let model = SemanticModel::from_bytes(template.as_bytes()).expect("template parses");

        let finding_messages = |configured_region: Option<&str>| -> BTreeSet<(String, String)> {
            lambda_layer_arn_length_diagnostics(&model, configured_region)
                .into_iter()
                .map(|diagnostic| {
                    let limit = diagnostic.message.rsplit_once(" is longer than ").map(|(_, limit)| limit.to_string());
                    (diagnostic.property_path.unwrap_or_default(), limit.unwrap_or_default())
                })
                .collect()
        };

        assert_eq!(
            finding_messages(Some("eu-west-1")),
            BTreeSet::from([
                ("Properties.Layers.0".to_string(), "188 in 'eu-west-1'".to_string()),
                ("Properties.Layers.1".to_string(), "188 in 'eu-west-1'".to_string()),
                ("Properties.Layers.2".to_string(), "188 in 'eu-west-1'".to_string()),
            ]),
            "a configured Region measures every literal layer, whatever Region it names"
        );
        assert_eq!(
            finding_messages(Some("us-gov-west-1")),
            BTreeSet::from([
                ("Properties.Layers.1".to_string(), "199 in 'us-gov-west-1'".to_string()),
                ("Properties.Layers.2".to_string(), "199 in 'us-gov-west-1'".to_string()),
            ]),
            "the configured Region's partition and Region set the limit"
        );
        assert_eq!(
            finding_messages(None),
            BTreeSet::from([
                ("Properties.Layers.0".to_string(), "188 in 'us-east-1'".to_string()),
                ("Properties.Layers.1".to_string(), "199 in 'us-gov-west-1'".to_string()),
            ]),
            "with no Region configured each ARN is measured in the Region it names and a non-ARN value is not judged"
        );
    }

    #[test]
    fn conditional_domain_validation_options_report_only_reachable_branch_options() {
        let template = "Conditions:
  IsProduction: !Equals [!Ref Environment, production]
Parameters:
  Environment: {Type: String}
Resources:
  OptionsOrNoValue:
    Type: AWS::CertificateManager::Certificate
    Properties:
      DomainName: www.example.com
      DomainValidationOptions: !If
        - IsProduction
        - - DomainName: www.example.com
            ValidationDomain: example.org
        - !Ref AWS::NoValue
  OptionsInBothBranches:
    Type: AWS::CertificateManager::Certificate
    Properties:
      DomainName: www.example.com
      DomainValidationOptions: !If
        - IsProduction
        - - DomainName: www.example.com
            ValidationDomain: example.com
          - DomainName: api.example.net
            ValidationDomain: example.org
        - - DomainName: www.example.com
            ValidationDomain: bar.com
";
        let model = SemanticModel::from_bytes(template.as_bytes()).expect("template parses");

        let diagnostics = certificate_validation_domain_diagnostics(&model);

        assert!(diagnostics.iter().all(|diagnostic| diagnostic.rule_id == "E3503"), "{diagnostics:?}");
        assert_eq!(
            scenario_finding_keys(&diagnostics),
            BTreeSet::from([
                (
                    "OptionsOrNoValue",
                    "Properties.DomainValidationOptions.0.DomainName",
                    scenario(&[("IsProduction", true)]),
                    (12, 13)
                ),
                (
                    "OptionsInBothBranches",
                    "Properties.DomainValidationOptions.1.DomainName",
                    scenario(&[("IsProduction", true)]),
                    (23, 13)
                ),
                (
                    "OptionsInBothBranches",
                    "Properties.DomainValidationOptions.0.DomainName",
                    scenario(&[("IsProduction", false)]),
                    (25, 13)
                ),
            ])
        );
    }

    #[test]
    fn conditional_action_lists_merge_the_conditions_of_every_list_that_selects_the_target_group() {
        let template = "Conditions:
  IsProduction: !Equals [!Ref Environment, production]
  UseWeighted: !Equals [!Ref Forwarding, weighted]
Parameters:
  Environment: {Type: String}
  Forwarding: {Type: String}
Resources:
  GeneveTargetGroup:
    Type: AWS::ElasticLoadBalancingV2::TargetGroup
    Properties:
      Protocol: GENEVE
  NestedGeneveTargetGroup:
    Type: AWS::ElasticLoadBalancingV2::TargetGroup
    Properties:
      Protocol: GENEVE
  HttpTargetGroup:
    Type: AWS::ElasticLoadBalancingV2::TargetGroup
    Properties:
      Protocol: HTTP
  ActionsOrNoValueRule:
    Type: AWS::ElasticLoadBalancingV2::ListenerRule
    Properties:
      Actions: !If
        - IsProduction
        - - Type: forward
            TargetGroupArn: !Ref GeneveTargetGroup
        - !Ref AWS::NoValue
  NestedListsRule:
    Type: AWS::ElasticLoadBalancingV2::ListenerRule
    Properties:
      Actions: !If
        - IsProduction
        - - Type: forward
            ForwardConfig:
              TargetGroups: !If
                - UseWeighted
                - - TargetGroupArn: !Ref NestedGeneveTargetGroup
                - - TargetGroupArn: !Ref HttpTargetGroup
        - - Type: forward
            TargetGroupArn: !Ref HttpTargetGroup
";
        let model = SemanticModel::from_bytes(template.as_bytes()).expect("template parses");

        let diagnostics = listener_rule_geneve_target_group_diagnostics(&model);

        assert!(diagnostics.iter().all(|diagnostic| diagnostic.rule_id == "E3711"), "{diagnostics:?}");
        assert_eq!(
            scenario_finding_keys(&diagnostics),
            BTreeSet::from([
                ("GeneveTargetGroup", "Properties.Protocol", scenario(&[("IsProduction", true)]), (11, 7)),
                (
                    "NestedGeneveTargetGroup",
                    "Properties.Protocol",
                    scenario(&[("IsProduction", true), ("UseWeighted", true)]),
                    (15, 7)
                ),
            ])
        );
    }

    #[test]
    fn conditional_container_definitions_report_only_branches_a_fargate_deployment_runs() {
        let template = "Conditions:
  IsProduction: !Equals [!Ref Environment, production]
Parameters:
  Environment: {Type: String}
Resources:
  TaskDefinition:
    Type: AWS::ECS::TaskDefinition
    Properties:
      ContainerDefinitions: !If
        - IsProduction
        - - Name: app
            LogConfiguration: {LogDriver: json-file}
        - - Name: app
            LogConfiguration: {LogDriver: awslogs}
          - Name: sidecar
            LogConfiguration: {LogDriver: journald}
  NoValueTaskDefinition:
    Type: AWS::ECS::TaskDefinition
    Properties:
      ContainerDefinitions: !If
        - IsProduction
        - !Ref AWS::NoValue
        - - Name: app
            LogConfiguration: {LogDriver: syslog}
  FargateService:
    Type: AWS::ECS::Service
    Properties:
      LaunchType: FARGATE
      TaskDefinition: !Ref TaskDefinition
  ProductionOnlyFargateService:
    Type: AWS::ECS::Service
    Properties:
      LaunchType: !If [IsProduction, FARGATE, EC2]
      TaskDefinition: !Ref NoValueTaskDefinition
";
        let model = SemanticModel::from_bytes(template.as_bytes()).expect("template parses");

        let diagnostics = fargate_service_log_driver_diagnostics(
            &model,
            &["awslogs".to_string(), "splunk".to_string(), "awsfirelens".to_string()],
            "Use a supported log driver",
        );

        assert!(diagnostics.iter().all(|diagnostic| diagnostic.rule_id == "E3713"), "{diagnostics:?}");
        assert_eq!(
            scenario_finding_keys(&diagnostics),
            BTreeSet::from([
                (
                    "TaskDefinition",
                    "Properties.ContainerDefinitions.0.LogConfiguration.LogDriver",
                    scenario(&[("IsProduction", true)]),
                    (12, 32)
                ),
                (
                    "TaskDefinition",
                    "Properties.ContainerDefinitions.1.LogConfiguration.LogDriver",
                    scenario(&[("IsProduction", false)]),
                    (16, 32)
                ),
            ])
        );
    }

    #[test]
    fn task_definitions_shared_by_several_fargate_services_report_each_finding_once() {
        let template = "Conditions:
  IsProduction: !Equals [!Ref Environment, production]
Parameters:
  Environment: {Type: String}
Resources:
  SharedTaskDefinition:
    Type: AWS::ECS::TaskDefinition
    Properties:
      ContainerDefinitions:
        - {Name: app, LogConfiguration: {LogDriver: json-file}}
        - {Name: sidecar, LogConfiguration: {LogDriver: syslog}}
  OppositeConditionsTaskDefinition:
    Type: AWS::ECS::TaskDefinition
    Properties:
      ContainerDefinitions:
        - {Name: app, LogConfiguration: {LogDriver: json-file}}
  PartlyConditionalTaskDefinition:
    Type: AWS::ECS::TaskDefinition
    Properties:
      ContainerDefinitions:
        - {Name: app, LogConfiguration: {LogDriver: json-file}}
  ConditionalDriverTaskDefinition:
    Type: AWS::ECS::TaskDefinition
    Properties:
      ContainerDefinitions:
        - {Name: app, LogConfiguration: {LogDriver: !If [IsProduction, syslog, journald]}}
  LaunchTypeService:
    Type: AWS::ECS::Service
    Properties: {LaunchType: FARGATE, TaskDefinition: !Ref SharedTaskDefinition}
  SecondLaunchTypeService:
    Type: AWS::ECS::Service
    Properties: {LaunchType: FARGATE, TaskDefinition: !Ref SharedTaskDefinition}
  StrategyService:
    Type: AWS::ECS::Service
    Properties:
      TaskDefinition: !Ref SharedTaskDefinition
      CapacityProviderStrategy:
        - {CapacityProvider: FARGATE, Weight: 1}
        - {CapacityProvider: FARGATE_SPOT, Weight: 1}
  ProductionService:
    Type: AWS::ECS::Service
    Properties:
      LaunchType: !If [IsProduction, FARGATE, EC2]
      TaskDefinition: !Ref OppositeConditionsTaskDefinition
  SecondProductionService:
    Type: AWS::ECS::Service
    Properties:
      LaunchType: !If [IsProduction, FARGATE, EC2]
      TaskDefinition: !Ref OppositeConditionsTaskDefinition
  DevelopmentService:
    Type: AWS::ECS::Service
    Properties:
      LaunchType: !If [IsProduction, EC2, FARGATE]
      TaskDefinition: !Ref OppositeConditionsTaskDefinition
  AlwaysService:
    Type: AWS::ECS::Service
    Properties: {LaunchType: FARGATE, TaskDefinition: !Ref PartlyConditionalTaskDefinition}
  SometimesService:
    Type: AWS::ECS::Service
    Properties:
      LaunchType: !If [IsProduction, FARGATE, EC2]
      TaskDefinition: !Ref PartlyConditionalTaskDefinition
  ConditionalDriverService:
    Type: AWS::ECS::Service
    Properties: {LaunchType: FARGATE, TaskDefinition: !Ref ConditionalDriverTaskDefinition}
  SecondConditionalDriverService:
    Type: AWS::ECS::Service
    Properties: {LaunchType: FARGATE, TaskDefinition: !Ref ConditionalDriverTaskDefinition}
";
        let model = SemanticModel::from_bytes(template.as_bytes()).expect("template parses");

        let diagnostics = fargate_service_log_driver_diagnostics(
            &model,
            &["awslogs".to_string(), "splunk".to_string(), "awsfirelens".to_string()],
            "Use a supported log driver",
        );

        let mut findings: Vec<(&str, &str, Vec<(String, bool)>)> = scenario_finding_keys(&diagnostics)
            .into_iter()
            .map(|(task_definition, path, conditions, _)| (task_definition, path, conditions))
            .collect();
        findings.sort();
        let first_container = "Properties.ContainerDefinitions.0.LogConfiguration.LogDriver";
        let second_container = "Properties.ContainerDefinitions.1.LogConfiguration.LogDriver";
        assert_eq!(
            findings,
            [
                ("ConditionalDriverTaskDefinition", first_container, scenario(&[("IsProduction", false)])),
                ("ConditionalDriverTaskDefinition", first_container, scenario(&[("IsProduction", true)])),
                ("OppositeConditionsTaskDefinition", first_container, scenario(&[("IsProduction", false)])),
                ("OppositeConditionsTaskDefinition", first_container, scenario(&[("IsProduction", true)])),
                ("PartlyConditionalTaskDefinition", first_container, scenario(&[])),
                ("PartlyConditionalTaskDefinition", first_container, scenario(&[("IsProduction", true)])),
                ("SharedTaskDefinition", first_container, scenario(&[])),
                ("SharedTaskDefinition", second_container, scenario(&[])),
            ]
        );
        assert_eq!(
            diagnostics.len(),
            findings.len(),
            "a finding several services lead to is handed over once: {diagnostics:?}"
        );
    }

    #[test]
    fn conditional_security_group_and_interface_lists_report_each_reachable_branch_member() {
        let template = "Conditions:
  IsProduction: !Equals [!Ref Environment, production]
Parameters:
  Environment: {Type: String}
  ExternalSecurityGroupIds: {Type: List<AWS::EC2::SecurityGroup::Id>}
Resources:
  VpcA: {Type: AWS::EC2::VPC}
  VpcB: {Type: AWS::EC2::VPC}
  SubnetA:
    Type: AWS::EC2::Subnet
    Properties: {VpcId: !Ref VpcA}
  SubnetB:
    Type: AWS::EC2::Subnet
    Properties: {VpcId: !Ref VpcB}
  SecurityGroupA:
    Type: AWS::EC2::SecurityGroup
    Properties: {VpcId: !Ref VpcA}
  SecurityGroupB:
    Type: AWS::EC2::SecurityGroup
    Properties: {VpcId: !Ref VpcB}
  FallbackSecurityGroupB:
    Type: AWS::EC2::SecurityGroup
    Properties: {VpcId: !Ref VpcB}
  GroupsOrNoValueLaunchTemplate:
    Type: AWS::EC2::LaunchTemplate
    Properties:
      LaunchTemplateData:
        SecurityGroupIds: !If [IsProduction, [!Ref SecurityGroupB], !Ref AWS::NoValue]
        NetworkInterfaces:
          - SubnetId: !Ref SubnetA
  GroupsOrParameterLaunchTemplate:
    Type: AWS::EC2::LaunchTemplate
    Properties:
      LaunchTemplateData:
        SecurityGroupIds: !If [IsProduction, !Ref ExternalSecurityGroupIds, [!Ref FallbackSecurityGroupB]]
        NetworkInterfaces:
          - SubnetId: !Ref SubnetA
  ConditionalInterfacesLaunchTemplate:
    Type: AWS::EC2::LaunchTemplate
    Properties:
      LaunchTemplateData:
        SecurityGroupIds: [!Ref SecurityGroupA]
        NetworkInterfaces: !If
          - IsProduction
          - - SubnetId: !Ref SubnetB
          - - SubnetId: !Ref SubnetA
";
        let model = SemanticModel::from_bytes(template.as_bytes()).expect("template parses");

        let diagnostics = launch_template_security_group_vpc_diagnostics(&model);

        assert!(diagnostics.iter().all(|diagnostic| diagnostic.rule_id == "E3714"), "{diagnostics:?}");
        assert_eq!(
            scenario_finding_keys(&diagnostics),
            BTreeSet::from([
                ("SecurityGroupB", "Properties.VpcId", scenario(&[("IsProduction", true)]), (20, 18)),
                ("FallbackSecurityGroupB", "Properties.VpcId", scenario(&[("IsProduction", false)]), (23, 18)),
                ("SecurityGroupA", "Properties.VpcId", scenario(&[("IsProduction", true)]), (17, 18)),
            ])
        );
    }

    #[test]
    fn conditional_restore_sources_report_only_the_deployments_without_a_source() {
        let template = "Conditions:
  RestoreFromSnapshot: !Equals [!Ref RestoreMode, snapshot]
  CloneSourceCluster: !Equals [!Ref RestoreMode, clone]
  IsProduction: !Equals [!Ref Environment, production]
  Never: !Equals [always, never]
Parameters:
  RestoreMode: {Type: String, AllowedValues: [fresh, snapshot, clone]}
  Environment: {Type: String}
Resources:
  SnapshotOrUnencryptedCluster:
    Type: AWS::RDS::DBCluster
    Properties:
      SnapshotIdentifier: !If [RestoreFromSnapshot, nightly, !Ref AWS::NoValue]
      StorageEncrypted: false
  SnapshotOrDefaultCluster:
    Type: AWS::RDS::DBCluster
    Properties:
      SnapshotIdentifier: !If [RestoreFromSnapshot, nightly, !Ref AWS::NoValue]
  SnapshotOrCloneOrEncryptedCluster:
    Type: AWS::RDS::DBCluster
    Properties:
      SnapshotIdentifier: !If [RestoreFromSnapshot, nightly, !Ref AWS::NoValue]
      SourceDBClusterIdentifier: !If [CloneSourceCluster, primary, !Ref AWS::NoValue]
      StorageEncrypted: true
  ProductionSnapshotCluster:
    Type: AWS::RDS::DBCluster
    Condition: IsProduction
    Properties:
      SnapshotIdentifier: !If [RestoreFromSnapshot, nightly, !Ref AWS::NoValue]
      StorageEncrypted: false
  SnapshotOrCloneCluster:
    Type: AWS::RDS::DBCluster
    Properties:
      SnapshotIdentifier: !If [RestoreFromSnapshot, nightly, !Ref AWS::NoValue]
      SourceDBClusterIdentifier: !If [RestoreFromSnapshot, !Ref AWS::NoValue, primary]
  SnapshotChoiceCluster:
    Type: AWS::RDS::DBCluster
    Properties:
      SnapshotIdentifier: !If [RestoreFromSnapshot, nightly, weekly]
      StorageEncrypted: false
  UnreachablyFreshCluster:
    Type: AWS::RDS::DBCluster
    Properties:
      SnapshotIdentifier: !If [Never, !Ref AWS::NoValue, nightly]
      StorageEncrypted: false
  OnSnapshotOrUnencrypted:
    Type: AWS::RDS::DBInstance
    Properties: {DBClusterIdentifier: !Ref SnapshotOrUnencryptedCluster, StorageEncrypted: true}
  OnSnapshotOrDefault:
    Type: AWS::RDS::DBInstance
    Properties: {DBClusterIdentifier: !Ref SnapshotOrDefaultCluster, StorageEncrypted: true}
  OnSnapshotOrCloneOrEncrypted:
    Type: AWS::RDS::DBInstance
    Properties: {DBClusterIdentifier: !Ref SnapshotOrCloneOrEncryptedCluster, StorageEncrypted: false}
  OnProductionSnapshot:
    Type: AWS::RDS::DBInstance
    Condition: IsProduction
    Properties: {DBClusterIdentifier: !Ref ProductionSnapshotCluster, StorageEncrypted: true}
  OnSnapshotOrClone:
    Type: AWS::RDS::DBInstance
    Properties: {DBClusterIdentifier: !Ref SnapshotOrCloneCluster, StorageEncrypted: true}
  OnSnapshotChoice:
    Type: AWS::RDS::DBInstance
    Properties: {DBClusterIdentifier: !Ref SnapshotChoiceCluster, StorageEncrypted: true}
  OnUnreachablyFresh:
    Type: AWS::RDS::DBInstance
    Properties: {DBClusterIdentifier: !Ref UnreachablyFreshCluster, StorageEncrypted: true}
";
        let model = SemanticModel::from_bytes(template.as_bytes()).expect("template parses");

        let diagnostics = db_instance_cluster_storage_encrypted_diagnostics(&model);

        assert!(diagnostics.iter().all(|diagnostic| diagnostic.rule_id == "E3709"), "{diagnostics:?}");
        assert_eq!(
            scenario_finding_keys(&diagnostics),
            BTreeSet::from([
                (
                    "OnSnapshotOrUnencrypted",
                    "Properties.StorageEncrypted",
                    scenario(&[("RestoreFromSnapshot", false)]),
                    (48, 74)
                ),
                (
                    "OnSnapshotOrDefault",
                    "Properties.StorageEncrypted",
                    scenario(&[("RestoreFromSnapshot", false)]),
                    (51, 70)
                ),
                (
                    "OnSnapshotOrCloneOrEncrypted",
                    "Properties.StorageEncrypted",
                    scenario(&[("CloneSourceCluster", false), ("RestoreFromSnapshot", false)]),
                    (54, 79)
                ),
                (
                    "OnProductionSnapshot",
                    "Properties.StorageEncrypted",
                    scenario(&[("IsProduction", true), ("RestoreFromSnapshot", false)]),
                    (58, 71)
                ),
            ])
        );
    }

    #[test]
    fn cluster_storage_encryption_removed_by_a_condition_is_the_unencrypted_default_in_that_deployment() {
        let template = "Conditions:
  Encrypted: !Equals [!Ref Encryption, enabled]
  IsProduction: !Equals [!Ref Environment, production]
Parameters:
  Encryption: {Type: String}
  Environment: {Type: String}
  ClusterEncrypted: {Type: String}
Resources:
  ElseNoValueCluster:
    Type: AWS::RDS::DBCluster
    Properties: {StorageEncrypted: !If [Encrypted, true, !Ref AWS::NoValue]}
  ThenNoValueCluster:
    Type: AWS::RDS::DBCluster
    Properties: {StorageEncrypted: !If [Encrypted, !Ref AWS::NoValue, true]}
  NestedNoValueCluster:
    Type: AWS::RDS::DBCluster
    Properties: {StorageEncrypted: !If [IsProduction, !If [Encrypted, true, !Ref AWS::NoValue], true]}
  FalseOrNoValueCluster:
    Type: AWS::RDS::DBCluster
    Properties: {StorageEncrypted: !If [Encrypted, false, !Ref AWS::NoValue]}
  ConditionalPropertiesCluster:
    Type: AWS::RDS::DBCluster
    Properties: !If [Encrypted, {StorageEncrypted: true}, {Engine: aurora-mysql}]
  SnapshotOrNoValueCluster:
    Type: AWS::RDS::DBCluster
    Properties:
      SnapshotIdentifier: !If [Encrypted, !Ref AWS::NoValue, nightly]
      StorageEncrypted: !If [Encrypted, true, !Ref AWS::NoValue]
  ParameterOrNoValueCluster:
    Type: AWS::RDS::DBCluster
    Properties: {StorageEncrypted: !If [Encrypted, !Ref ClusterEncrypted, !Ref AWS::NoValue]}
  OnElseNoValue:
    Type: AWS::RDS::DBInstance
    Properties: {DBClusterIdentifier: !Ref ElseNoValueCluster, StorageEncrypted: true}
  OnThenNoValue:
    Type: AWS::RDS::DBInstance
    Properties: {DBClusterIdentifier: !Ref ThenNoValueCluster, StorageEncrypted: true}
  OnNestedNoValue:
    Type: AWS::RDS::DBInstance
    Properties: {DBClusterIdentifier: !Ref NestedNoValueCluster, StorageEncrypted: true}
  OnFalseOrNoValue:
    Type: AWS::RDS::DBInstance
    Properties: {DBClusterIdentifier: !Ref FalseOrNoValueCluster, StorageEncrypted: true}
  OnConditionalProperties:
    Type: AWS::RDS::DBInstance
    Properties: {DBClusterIdentifier: !Ref ConditionalPropertiesCluster, StorageEncrypted: true}
  OmittedOnElseNoValue:
    Type: AWS::RDS::DBInstance
    Properties: {DBClusterIdentifier: !Ref ElseNoValueCluster}
  FollowingOnElseNoValue:
    Type: AWS::RDS::DBInstance
    Properties: {DBClusterIdentifier: !Ref ElseNoValueCluster, StorageEncrypted: !If [Encrypted, true, false]}
  OnSnapshotOrNoValue:
    Type: AWS::RDS::DBInstance
    Properties: {DBClusterIdentifier: !Ref SnapshotOrNoValueCluster, StorageEncrypted: true}
  OnParameterOrNoValue:
    Type: AWS::RDS::DBInstance
    Condition: Encrypted
    Properties: {DBClusterIdentifier: !Ref ParameterOrNoValueCluster, StorageEncrypted: false}
";
        let model = SemanticModel::from_bytes(template.as_bytes()).expect("template parses");

        let diagnostics = db_instance_cluster_storage_encrypted_diagnostics(&model);

        assert!(diagnostics.iter().all(|diagnostic| diagnostic.rule_id == "E3709"), "{diagnostics:?}");
        assert_eq!(diagnostics.len(), 6, "{diagnostics:?}");
        assert_eq!(
            scenario_finding_keys(&diagnostics),
            BTreeSet::from([
                ("OnElseNoValue", "Properties.StorageEncrypted", scenario(&[("Encrypted", false)]), (34, 64)),
                ("OnThenNoValue", "Properties.StorageEncrypted", scenario(&[("Encrypted", true)]), (37, 64)),
                (
                    "OnNestedNoValue",
                    "Properties.StorageEncrypted",
                    scenario(&[("Encrypted", false), ("IsProduction", true)]),
                    (40, 66)
                ),
                ("OnFalseOrNoValue", "Properties.StorageEncrypted", scenario(&[("Encrypted", false)]), (43, 67)),
                ("OnFalseOrNoValue", "Properties.StorageEncrypted", scenario(&[("Encrypted", true)]), (43, 67)),
                ("OnConditionalProperties", "Properties.StorageEncrypted", scenario(&[("Encrypted", false)]), (46, 74)),
            ]),
            "a removed StorageEncrypted is the unencrypted default, a snapshot present there settles it instead, and a \
             parameter stays unknown"
        );
    }

    #[test]
    fn conditional_detector_configurations_report_each_conflicting_deployment_with_its_conditions() {
        let template = "Conditions:
  UseFeatures: !Equals [!Ref FeatureRollout, features]
  IsProduction: !Equals [!Ref Environment, production]
Parameters:
  FeatureRollout: {Type: String}
  Environment: {Type: String}
Resources:
  BothConfigured:
    Type: AWS::GuardDuty::Detector
    Properties:
      DataSources: {S3Logs: {Enable: true}}
      Features: [{Name: S3_DATA_EVENTS, Status: ENABLED}]
  ConditionalFeatures:
    Type: AWS::GuardDuty::Detector
    Properties:
      DataSources: {S3Logs: {Enable: true}}
      Features: !If [UseFeatures, [{Name: S3_DATA_EVENTS, Status: ENABLED}], !Ref AWS::NoValue]
  IndependentlyConditional:
    Type: AWS::GuardDuty::Detector
    Properties:
      DataSources: !If [IsProduction, {S3Logs: {Enable: true}}, !Ref AWS::NoValue]
      Features: !If [UseFeatures, [{Name: RUNTIME_MONITORING, Status: ENABLED}], !Ref AWS::NoValue]
  ProductionConditionalFeatures:
    Type: AWS::GuardDuty::Detector
    Condition: IsProduction
    Properties:
      DataSources: {S3Logs: {Enable: true}}
      Features: !If [UseFeatures, [{Name: EBS_MALWARE_PROTECTION, Status: ENABLED}], !Ref AWS::NoValue]
  MutuallyExclusive:
    Type: AWS::GuardDuty::Detector
    Properties:
      DataSources: !If [UseFeatures, !Ref AWS::NoValue, {S3Logs: {Enable: true}}]
      Features: !If [UseFeatures, [{Name: S3_DATA_EVENTS, Status: ENABLED}], !Ref AWS::NoValue]
";
        let model = SemanticModel::from_bytes(template.as_bytes()).expect("template parses");

        let diagnostics = guardduty_detector_configuration_diagnostics(&model);

        assert!(diagnostics.iter().all(|diagnostic| diagnostic.rule_id == "E3063"), "{diagnostics:?}");
        assert_eq!(
            scenario_finding_keys(&diagnostics),
            BTreeSet::from([
                ("BothConfigured", "Properties", scenario(&[]), (10, 5)),
                ("ConditionalFeatures", "Properties", scenario(&[("UseFeatures", true)]), (15, 5)),
                (
                    "IndependentlyConditional",
                    "Properties",
                    scenario(&[("IsProduction", true), ("UseFeatures", true)]),
                    (20, 5)
                ),
                (
                    "ProductionConditionalFeatures",
                    "Properties",
                    scenario(&[("IsProduction", true), ("UseFeatures", true)]),
                    (26, 5)
                ),
            ])
        );
    }

    #[test]
    fn fargate_capacity_provider_strategies_report_each_provably_fargate_deployment_once() {
        let template = "Conditions:
  IsProduction: !Equals [!Ref Environment, production]
  UseSpot: !Equals [!Ref SpotTolerance, spot]
  Never: !Equals [always, never]
Parameters:
  Environment: {Type: String}
  SpotTolerance: {Type: String}
  CapacityProviderName: {Type: String}
Resources:
  AsgProvider: {Type: AWS::ECS::CapacityProvider}
  TaskDefinition:
    Type: AWS::ECS::TaskDefinition
    Properties:
      ContainerDefinitions:
        - {Name: app, Image: nginx, LogConfiguration: {LogDriver: json-file}}
  BothFargateProvidersService:
    Type: AWS::ECS::Service
    Properties:
      TaskDefinition: !Ref TaskDefinition
      CapacityProviderStrategy:
        - {CapacityProvider: FARGATE, Base: 1, Weight: 1}
        - {CapacityProvider: FARGATE_SPOT, Weight: 3}
  StrategyOrNoValueService:
    Type: AWS::ECS::Service
    Properties:
      TaskDefinition: !Ref TaskDefinition
      CapacityProviderStrategy: !If [IsProduction, [{CapacityProvider: FARGATE_SPOT, Weight: 1}], !Ref AWS::NoValue]
  ProviderOrAsgService:
    Type: AWS::ECS::Service
    Properties:
      TaskDefinition: !Ref TaskDefinition
      CapacityProviderStrategy:
        - {CapacityProvider: !If [IsProduction, FARGATE, !Ref AsgProvider], Weight: 1}
  SpotOrOnDemandService:
    Type: AWS::ECS::Service
    Properties:
      TaskDefinition: !Ref TaskDefinition
      CapacityProviderStrategy:
        - {CapacityProvider: !If [UseSpot, FARGATE_SPOT, FARGATE], Weight: 1}
  AsgService:
    Type: AWS::ECS::Service
    Properties:
      TaskDefinition: !Ref TaskDefinition
      CapacityProviderStrategy:
        - {CapacityProvider: !Ref AsgProvider, Weight: 1}
  ParameterProviderService:
    Type: AWS::ECS::Service
    Properties:
      TaskDefinition: !Ref TaskDefinition
      CapacityProviderStrategy:
        - {CapacityProvider: !Ref CapacityProviderName, Weight: 1}
  UnreachableFargateService:
    Type: AWS::ECS::Service
    Properties:
      TaskDefinition: !Ref TaskDefinition
      CapacityProviderStrategy:
        - {CapacityProvider: !If [Never, FARGATE, !Ref AsgProvider], Weight: 1}
";
        let model = SemanticModel::from_bytes(template.as_bytes()).expect("template parses");
        let default_fargate_scenarios_by_cluster = default_fargate_scenarios_by_cluster(&model);

        let fargate_scenarios: BTreeMap<&str, BTreeSet<Vec<(String, bool)>>> = [
            "BothFargateProvidersService",
            "StrategyOrNoValueService",
            "ProviderOrAsgService",
            "SpotOrOnDemandService",
            "AsgService",
            "ParameterProviderService",
            "UnreachableFargateService",
        ]
        .into_iter()
        .map(|service_id| {
            let scenarios = fargate_service_scenarios(&model, service_id, &default_fargate_scenarios_by_cluster);
            let distinct_scenarios: BTreeSet<Vec<(String, bool)>> =
                scenarios.iter().map(sorted_scenario_conditions).collect();
            assert_eq!(scenarios.len(), distinct_scenarios.len(), "{service_id} repeats a deployment: {scenarios:?}");
            (service_id, distinct_scenarios)
        })
        .collect();

        assert_eq!(
            fargate_scenarios,
            BTreeMap::from([
                ("BothFargateProvidersService", BTreeSet::from([scenario(&[])])),
                ("StrategyOrNoValueService", BTreeSet::from([scenario(&[("IsProduction", true)])])),
                ("ProviderOrAsgService", BTreeSet::from([scenario(&[("IsProduction", true)])])),
                (
                    "SpotOrOnDemandService",
                    BTreeSet::from([scenario(&[("UseSpot", false)]), scenario(&[("UseSpot", true)])])
                ),
                ("AsgService", BTreeSet::new()),
                ("ParameterProviderService", BTreeSet::new()),
                ("UnreachableFargateService", BTreeSet::new()),
            ])
        );
    }

    #[test]
    fn fargate_capacity_provider_entries_place_tasks_only_through_a_positive_weight_or_base() {
        let template = "Conditions:
  IsProduction: !Equals [!Ref Environment, production]
  IsGold: !Equals [!Ref Tier, gold]
  Never: !Equals [always, never]
Parameters:
  Environment: {Type: String}
  Tier: {Type: String}
  FargateWeight: {Type: Number}
  FargateBase: {Type: Number}
  CapacityProviderName: {Type: String}
Resources:
  AsgProvider: {Type: AWS::ECS::CapacityProvider}
  TaskDefinition:
    Type: AWS::ECS::TaskDefinition
    Properties:
      ContainerDefinitions:
        - {Name: app, Image: nginx, LogConfiguration: {LogDriver: json-file}}
  ZeroWeightZeroBaseService:
    Type: AWS::ECS::Service
    Properties:
      TaskDefinition: !Ref TaskDefinition
      CapacityProviderStrategy:
        - {CapacityProvider: FARGATE, Weight: 0, Base: 0}
        - {CapacityProvider: !Ref AsgProvider, Weight: 1}
  SpotZeroWeightZeroBaseService:
    Type: AWS::ECS::Service
    Properties:
      TaskDefinition: !Ref TaskDefinition
      CapacityProviderStrategy:
        - {CapacityProvider: FARGATE_SPOT, Weight: 0, Base: 0}
        - {CapacityProvider: !Ref AsgProvider, Weight: 1}
  StringZeroWeightService:
    Type: AWS::ECS::Service
    Properties:
      TaskDefinition: !Ref TaskDefinition
      CapacityProviderStrategy:
        - {CapacityProvider: FARGATE, Weight: '0', Base: '0'}
        - {CapacityProvider: !Ref AsgProvider, Weight: 1}
  OmittedWeightAndBaseService:
    Type: AWS::ECS::Service
    Properties:
      TaskDefinition: !Ref TaskDefinition
      CapacityProviderStrategy:
        - {CapacityProvider: FARGATE}
        - {CapacityProvider: !Ref AsgProvider, Weight: 1}
  ParameterWeightService:
    Type: AWS::ECS::Service
    Properties:
      TaskDefinition: !Ref TaskDefinition
      CapacityProviderStrategy:
        - {CapacityProvider: FARGATE, Weight: !Ref FargateWeight}
        - {CapacityProvider: !Ref AsgProvider, Weight: 1}
  RemovedWeightService:
    Type: AWS::ECS::Service
    Properties:
      TaskDefinition: !Ref TaskDefinition
      CapacityProviderStrategy:
        - {CapacityProvider: FARGATE, Weight: !If [IsProduction, 0, !Ref AWS::NoValue]}
        - {CapacityProvider: !Ref AsgProvider, Weight: 1}
  BaseOnlyService:
    Type: AWS::ECS::Service
    Properties:
      TaskDefinition: !Ref TaskDefinition
      CapacityProviderStrategy:
        - {CapacityProvider: FARGATE, Weight: 0, Base: 2}
        - {CapacityProvider: !Ref AsgProvider, Weight: 1}
  WeightOneService:
    Type: AWS::ECS::Service
    Properties:
      TaskDefinition: !Ref TaskDefinition
      CapacityProviderStrategy:
        - {CapacityProvider: FARGATE, Weight: 1}
        - {CapacityProvider: !Ref AsgProvider, Weight: 1}
  StringWeightService:
    Type: AWS::ECS::Service
    Properties:
      TaskDefinition: !Ref TaskDefinition
      CapacityProviderStrategy:
        - {CapacityProvider: FARGATE_SPOT, Weight: '1'}
        - {CapacityProvider: !Ref AsgProvider, Weight: 1}
  LoneEntryService:
    Type: AWS::ECS::Service
    Properties:
      TaskDefinition: !Ref TaskDefinition
      CapacityProviderStrategy:
        - {CapacityProvider: FARGATE}
  LoneZeroWeightService:
    Type: AWS::ECS::Service
    Properties:
      TaskDefinition: !Ref TaskDefinition
      CapacityProviderStrategy:
        - {CapacityProvider: FARGATE, Weight: 0, Base: 0}
  ConditionalWeightService:
    Type: AWS::ECS::Service
    Properties:
      TaskDefinition: !Ref TaskDefinition
      CapacityProviderStrategy:
        - {CapacityProvider: FARGATE, Weight: !If [IsProduction, 1, 0]}
        - {CapacityProvider: !Ref AsgProvider, Weight: 1}
  ConditionalEntryService:
    Type: AWS::ECS::Service
    Properties:
      TaskDefinition: !Ref TaskDefinition
      CapacityProviderStrategy:
        - !If [IsProduction, {CapacityProvider: FARGATE_SPOT, Weight: 1}, !Ref AWS::NoValue]
        - {CapacityProvider: !Ref AsgProvider, Weight: 1}
  RemovedSiblingService:
    Type: AWS::ECS::Service
    Properties:
      TaskDefinition: !Ref TaskDefinition
      CapacityProviderStrategy:
        - {CapacityProvider: FARGATE}
        - !If [IsProduction, {CapacityProvider: !Ref AsgProvider, Weight: 1}, !Ref AWS::NoValue]
  OnePlacingEntryService:
    Type: AWS::ECS::Service
    Properties:
      TaskDefinition: !Ref TaskDefinition
      CapacityProviderStrategy:
        - {CapacityProvider: FARGATE, Weight: 0, Base: 0}
        - {CapacityProvider: FARGATE_SPOT, Weight: 1}
  BaseWithParameterWeightService:
    Type: AWS::ECS::Service
    Properties:
      TaskDefinition: !Ref TaskDefinition
      CapacityProviderStrategy:
        - {CapacityProvider: FARGATE, Weight: !Ref FargateWeight, Base: 2}
        - {CapacityProvider: !Ref AsgProvider, Weight: 1}
  BaseWithRemovedWeightService:
    Type: AWS::ECS::Service
    Properties:
      TaskDefinition: !Ref TaskDefinition
      CapacityProviderStrategy:
        - {CapacityProvider: FARGATE, Weight: !If [IsProduction, !Ref AWS::NoValue, !Ref AWS::NoValue], Base: 2}
        - {CapacityProvider: !Ref AsgProvider, Weight: 1}
  StringBaseService:
    Type: AWS::ECS::Service
    Properties:
      TaskDefinition: !Ref TaskDefinition
      CapacityProviderStrategy:
        - {CapacityProvider: FARGATE, Base: '2'}
        - {CapacityProvider: !Ref AsgProvider, Weight: 1}
  WeightWithParameterBaseService:
    Type: AWS::ECS::Service
    Properties:
      TaskDefinition: !Ref TaskDefinition
      CapacityProviderStrategy:
        - {CapacityProvider: FARGATE, Weight: 1, Base: !Ref FargateBase}
        - {CapacityProvider: !Ref AsgProvider, Weight: 1}
  TwoRemovedSiblingsService:
    Type: AWS::ECS::Service
    Properties:
      TaskDefinition: !Ref TaskDefinition
      CapacityProviderStrategy:
        - {CapacityProvider: FARGATE}
        - !If [IsProduction, {CapacityProvider: !Ref AsgProvider, Weight: 1}, !Ref AWS::NoValue]
        - !If [IsGold, {CapacityProvider: FARGATE_SPOT, Weight: 1}, !Ref AWS::NoValue]
  ThreeRemovedSiblingsService:
    Type: AWS::ECS::Service
    Properties:
      TaskDefinition: !Ref TaskDefinition
      CapacityProviderStrategy:
        - {CapacityProvider: FARGATE}
        - !If [IsProduction, {CapacityProvider: !Ref AsgProvider, Weight: 1}, !Ref AWS::NoValue]
        - !If [IsGold, {CapacityProvider: FARGATE_SPOT, Weight: 1}, !Ref AWS::NoValue]
        - !If [Never, {CapacityProvider: !Ref AsgProvider, Weight: 2}, !Ref AWS::NoValue]
  AlwaysRemovedSiblingService:
    Type: AWS::ECS::Service
    Properties:
      TaskDefinition: !Ref TaskDefinition
      CapacityProviderStrategy:
        - {CapacityProvider: FARGATE}
        - !If [Never, {CapacityProvider: !Ref AsgProvider, Weight: 1}, !Ref AWS::NoValue]
  UnevenBranchesService:
    Type: AWS::ECS::Service
    Properties:
      TaskDefinition: !Ref TaskDefinition
      CapacityProviderStrategy: !If
        - IsProduction
        - [{CapacityProvider: FARGATE}, {CapacityProvider: !Ref AsgProvider, Weight: 1}]
        - [{CapacityProvider: FARGATE}]
  ParameterSiblingService:
    Type: AWS::ECS::Service
    Properties:
      TaskDefinition: !Ref TaskDefinition
      CapacityProviderStrategy:
        - {CapacityProvider: FARGATE}
        - {CapacityProvider: !Ref CapacityProviderName, Weight: 1}
  ConditionalServiceWithRemovedSibling:
    Type: AWS::ECS::Service
    Condition: IsProduction
    Properties:
      TaskDefinition: !Ref TaskDefinition
      CapacityProviderStrategy:
        - {CapacityProvider: FARGATE}
        - !If [IsGold, {CapacityProvider: !Ref AsgProvider, Weight: 1}, !Ref AWS::NoValue]
";
        let model = SemanticModel::from_bytes(template.as_bytes()).expect("template parses");
        let default_fargate_scenarios_by_cluster = default_fargate_scenarios_by_cluster(&model);

        let fargate_scenarios: BTreeMap<&str, BTreeSet<Vec<(String, bool)>>> = [
            "ZeroWeightZeroBaseService",
            "SpotZeroWeightZeroBaseService",
            "StringZeroWeightService",
            "OmittedWeightAndBaseService",
            "ParameterWeightService",
            "RemovedWeightService",
            "BaseOnlyService",
            "WeightOneService",
            "StringWeightService",
            "LoneEntryService",
            "LoneZeroWeightService",
            "ConditionalWeightService",
            "ConditionalEntryService",
            "RemovedSiblingService",
            "OnePlacingEntryService",
            "BaseWithParameterWeightService",
            "BaseWithRemovedWeightService",
            "StringBaseService",
            "WeightWithParameterBaseService",
            "TwoRemovedSiblingsService",
            "ThreeRemovedSiblingsService",
            "AlwaysRemovedSiblingService",
            "UnevenBranchesService",
            "ParameterSiblingService",
            "ConditionalServiceWithRemovedSibling",
        ]
        .into_iter()
        .map(|service_id| {
            let scenarios = fargate_service_scenarios(&model, service_id, &default_fargate_scenarios_by_cluster);
            let distinct_scenarios: BTreeSet<Vec<(String, bool)>> =
                scenarios.iter().map(sorted_scenario_conditions).collect();
            assert_eq!(scenarios.len(), distinct_scenarios.len(), "{service_id} repeats a deployment: {scenarios:?}");
            (service_id, distinct_scenarios)
        })
        .collect();

        assert_eq!(
            fargate_scenarios,
            BTreeMap::from([
                ("ZeroWeightZeroBaseService", BTreeSet::new()),
                ("SpotZeroWeightZeroBaseService", BTreeSet::new()),
                ("StringZeroWeightService", BTreeSet::new()),
                ("OmittedWeightAndBaseService", BTreeSet::new()),
                ("ParameterWeightService", BTreeSet::new()),
                ("RemovedWeightService", BTreeSet::new()),
                ("BaseOnlyService", BTreeSet::from([scenario(&[])])),
                ("WeightOneService", BTreeSet::from([scenario(&[])])),
                ("StringWeightService", BTreeSet::from([scenario(&[])])),
                ("LoneEntryService", BTreeSet::new()),
                ("LoneZeroWeightService", BTreeSet::new()),
                ("ConditionalWeightService", BTreeSet::from([scenario(&[("IsProduction", true)])])),
                ("ConditionalEntryService", BTreeSet::from([scenario(&[("IsProduction", true)])])),
                ("RemovedSiblingService", BTreeSet::new()),
                ("OnePlacingEntryService", BTreeSet::from([scenario(&[])])),
                ("BaseWithParameterWeightService", BTreeSet::from([scenario(&[])])),
                ("BaseWithRemovedWeightService", BTreeSet::from([scenario(&[])])),
                ("StringBaseService", BTreeSet::from([scenario(&[])])),
                ("WeightWithParameterBaseService", BTreeSet::from([scenario(&[])])),
                ("TwoRemovedSiblingsService", BTreeSet::from([scenario(&[("IsGold", true)])])),
                ("ThreeRemovedSiblingsService", BTreeSet::from([scenario(&[("IsGold", true)])])),
                ("AlwaysRemovedSiblingService", BTreeSet::new()),
                ("UnevenBranchesService", BTreeSet::new()),
                ("ParameterSiblingService", BTreeSet::new()),
                ("ConditionalServiceWithRemovedSibling", BTreeSet::new()),
            ]),
            "a positive base places tasks whatever the weight, and an entry without a positive count places no task, \
             even alone in a deployment"
        );
    }

    #[test]
    fn fargate_capacity_provider_entries_place_tasks_only_in_a_strategy_with_a_positive_weight() {
        let template = "Conditions:
  IsProduction: !Equals [!Ref Environment, production]
  IsGold: !Equals [!Ref Tier, gold]
Parameters:
  Environment: {Type: String}
  Tier: {Type: String}
  AsgWeight: {Type: Number}
  AsgProviderName: {Type: String}
Resources:
  AllZeroWeightsService:
    Type: AWS::ECS::Service
    Properties:
      CapacityProviderStrategy:
        - {CapacityProvider: FARGATE, Weight: 0, Base: 2}
        - {CapacityProvider: !Ref AsgProviderName, Weight: 0}
  StringZeroWeightsService:
    Type: AWS::ECS::Service
    Properties:
      CapacityProviderStrategy:
        - {CapacityProvider: FARGATE, Weight: '0', Base: 2}
        - {CapacityProvider: !Ref AsgProviderName, Weight: '0'}
  OmittedWeightsService:
    Type: AWS::ECS::Service
    Properties:
      CapacityProviderStrategy:
        - {CapacityProvider: FARGATE_SPOT, Base: 2}
        - {CapacityProvider: !Ref AsgProviderName}
  ParameterWeightService:
    Type: AWS::ECS::Service
    Properties:
      CapacityProviderStrategy:
        - {CapacityProvider: FARGATE, Base: 2}
        - {CapacityProvider: !Ref AsgProviderName, Weight: !Ref AsgWeight}
  LoneBaseService:
    Type: AWS::ECS::Service
    Properties:
      CapacityProviderStrategy:
        - {CapacityProvider: FARGATE, Weight: 0, Base: 2}
  ConditionalSiblingWeightService:
    Type: AWS::ECS::Service
    Properties:
      CapacityProviderStrategy:
        - {CapacityProvider: FARGATE, Base: 2}
        - {CapacityProvider: !Ref AsgProviderName, Weight: !If [IsProduction, 1, !Ref AWS::NoValue]}
  ConditionalSiblingEntryService:
    Type: AWS::ECS::Service
    Properties:
      CapacityProviderStrategy:
        - {CapacityProvider: FARGATE_SPOT, Base: 1}
        - !If [IsGold, {CapacityProvider: !Ref AsgProviderName, Weight: 1}, !Ref AWS::NoValue]
  ConditionalOwnAndSiblingWeightService:
    Type: AWS::ECS::Service
    Properties:
      CapacityProviderStrategy:
        - {CapacityProvider: FARGATE, Weight: 1}
        - {CapacityProvider: !Ref AsgProviderName, Weight: !If [IsProduction, 2, 0]}
  StringSiblingWeightService:
    Type: AWS::ECS::Service
    Properties:
      CapacityProviderStrategy:
        - {CapacityProvider: FARGATE, Base: 1}
        - {CapacityProvider: !Ref AsgProviderName, Weight: '3'}
";
        let model = SemanticModel::from_bytes(template.as_bytes()).expect("template parses");
        let default_fargate_scenarios_by_cluster = default_fargate_scenarios_by_cluster(&model);

        let fargate_scenarios: BTreeMap<&str, BTreeSet<Vec<(String, bool)>>> = [
            "AllZeroWeightsService",
            "StringZeroWeightsService",
            "OmittedWeightsService",
            "ParameterWeightService",
            "LoneBaseService",
            "ConditionalSiblingWeightService",
            "ConditionalSiblingEntryService",
            "ConditionalOwnAndSiblingWeightService",
            "StringSiblingWeightService",
        ]
        .into_iter()
        .map(|service_id| {
            let scenarios = fargate_service_scenarios(&model, service_id, &default_fargate_scenarios_by_cluster);
            let distinct_scenarios: BTreeSet<Vec<(String, bool)>> =
                scenarios.iter().map(sorted_scenario_conditions).collect();
            assert_eq!(scenarios.len(), distinct_scenarios.len(), "{service_id} repeats a deployment: {scenarios:?}");
            (service_id, distinct_scenarios)
        })
        .collect();

        assert_eq!(
            fargate_scenarios,
            BTreeMap::from([
                ("AllZeroWeightsService", BTreeSet::new()),
                ("StringZeroWeightsService", BTreeSet::new()),
                ("OmittedWeightsService", BTreeSet::new()),
                ("ParameterWeightService", BTreeSet::new()),
                ("LoneBaseService", BTreeSet::new()),
                ("ConditionalSiblingWeightService", BTreeSet::from([scenario(&[("IsProduction", true)])])),
                ("ConditionalSiblingEntryService", BTreeSet::from([scenario(&[("IsGold", true)])])),
                ("ConditionalOwnAndSiblingWeightService", BTreeSet::from([scenario(&[])])),
                ("StringSiblingWeightService", BTreeSet::from([scenario(&[])])),
            ]),
            "a Fargate base places tasks only where some entry has a literal positive weight, and a deployment \
             already placing tasks unconditionally is not repeated per sibling weight"
        );
    }

    #[test]
    fn services_without_launch_type_or_strategy_place_tasks_with_their_cluster_default_strategy() {
        let template = "Conditions:
  IsProduction: !Equals [!Ref Environment, production]
  HasCluster: !Equals [!Ref Tier, gold]
Parameters:
  Environment: {Type: String}
  Tier: {Type: String}
  AsgProviderName: {Type: String}
  ClusterName: {Type: String}
  LaunchTypeName: {Type: String}
Resources:
  FargateCluster:
    Type: AWS::ECS::Cluster
    Properties:
      DefaultCapacityProviderStrategy: [{CapacityProvider: FARGATE, Weight: 1}]
  ConditionalDefaultCluster:
    Type: AWS::ECS::Cluster
    Properties:
      DefaultCapacityProviderStrategy: !If
        - IsProduction
        - [{CapacityProvider: FARGATE_SPOT, Weight: 1}]
        - [{CapacityProvider: !Ref AsgProviderName, Weight: 1}]
  AllZeroCluster:
    Type: AWS::ECS::Cluster
    Properties:
      DefaultCapacityProviderStrategy:
        - {CapacityProvider: FARGATE, Base: 2}
        - {CapacityProvider: !Ref AsgProviderName, Weight: 0}
  GatedCluster:
    Type: AWS::ECS::Cluster
    Condition: HasCluster
    Properties:
      DefaultCapacityProviderStrategy: [{CapacityProvider: FARGATE, Weight: 1}]
  AssociatedCluster: {Type: AWS::ECS::Cluster}
  AssociatedClusterProviders:
    Type: AWS::ECS::ClusterCapacityProviderAssociations
    Condition: IsProduction
    Properties:
      Cluster: !Ref AssociatedCluster
      DefaultCapacityProviderStrategy: [{CapacityProvider: FARGATE, Weight: 1}]
  DualSourceCluster:
    Type: AWS::ECS::Cluster
    Properties:
      DefaultCapacityProviderStrategy: [{CapacityProvider: FARGATE, Weight: 1}]
  DualSourceClusterProviders:
    Type: AWS::ECS::ClusterCapacityProviderAssociations
    Properties:
      Cluster: !Ref DualSourceCluster
      DefaultCapacityProviderStrategy: [{CapacityProvider: FARGATE, Weight: 1}]
  TwiceAssociatedCluster: {Type: AWS::ECS::Cluster}
  FirstTwiceAssociatedClusterProviders:
    Type: AWS::ECS::ClusterCapacityProviderAssociations
    Properties:
      Cluster: !Ref TwiceAssociatedCluster
      DefaultCapacityProviderStrategy: [{CapacityProvider: FARGATE, Weight: 1}]
  SecondTwiceAssociatedClusterProviders:
    Type: AWS::ECS::ClusterCapacityProviderAssociations
    Properties:
      Cluster: !Ref TwiceAssociatedCluster
      DefaultCapacityProviderStrategy: [{CapacityProvider: FARGATE, Weight: 1}]
  OmittedPlacementService:
    Type: AWS::ECS::Service
    Properties: {Cluster: !Ref FargateCluster}
  ArnClusterService:
    Type: AWS::ECS::Service
    Properties: {Cluster: !GetAtt FargateCluster.Arn}
  EmptyStrategyService:
    Type: AWS::ECS::Service
    Properties: {Cluster: !Ref FargateCluster, CapacityProviderStrategy: []}
  ConditionalEmptyStrategyService:
    Type: AWS::ECS::Service
    Properties:
      Cluster: !Ref FargateCluster
      CapacityProviderStrategy: !If [IsProduction, [], [{CapacityProvider: !Ref AsgProviderName, Weight: 1}]]
  RemovedLaunchTypeService:
    Type: AWS::ECS::Service
    Properties: {Cluster: !Ref FargateCluster, LaunchType: !If [IsProduction, !Ref AWS::NoValue, EC2]}
  Ec2LaunchTypeService:
    Type: AWS::ECS::Service
    Properties: {Cluster: !Ref FargateCluster, LaunchType: EC2}
  ParameterLaunchTypeService:
    Type: AWS::ECS::Service
    Properties: {Cluster: !Ref FargateCluster, LaunchType: !Ref LaunchTypeName}
  ConditionalDefaultService:
    Type: AWS::ECS::Service
    Properties: {Cluster: !Ref ConditionalDefaultCluster}
  ConditionalClusterService:
    Type: AWS::ECS::Service
    Properties: {Cluster: !If [IsProduction, !Ref FargateCluster, !Ref AllZeroCluster]}
  AllZeroDefaultService:
    Type: AWS::ECS::Service
    Properties: {Cluster: !Ref AllZeroCluster}
  GatedClusterService:
    Type: AWS::ECS::Service
    Properties: {Cluster: !If [HasCluster, !Ref GatedCluster, !Ref ClusterName]}
  ExternalClusterService:
    Type: AWS::ECS::Service
    Properties: {Cluster: !Ref ClusterName}
  DefaultClusterService:
    Type: AWS::ECS::Service
  AssociationDefaultService:
    Type: AWS::ECS::Service
    Properties: {Cluster: !Ref AssociatedCluster}
  DualSourceService:
    Type: AWS::ECS::Service
    Properties: {Cluster: !Ref DualSourceCluster}
  TwiceAssociatedService:
    Type: AWS::ECS::Service
    Properties: {Cluster: !Ref TwiceAssociatedCluster}
";
        let model = SemanticModel::from_bytes(template.as_bytes()).expect("template parses");
        let default_fargate_scenarios_by_cluster = default_fargate_scenarios_by_cluster(&model);

        let fargate_scenarios: BTreeMap<&str, BTreeSet<Vec<(String, bool)>>> = [
            "OmittedPlacementService",
            "ArnClusterService",
            "EmptyStrategyService",
            "ConditionalEmptyStrategyService",
            "RemovedLaunchTypeService",
            "Ec2LaunchTypeService",
            "ParameterLaunchTypeService",
            "ConditionalDefaultService",
            "ConditionalClusterService",
            "AllZeroDefaultService",
            "GatedClusterService",
            "ExternalClusterService",
            "DefaultClusterService",
            "AssociationDefaultService",
            "DualSourceService",
            "TwiceAssociatedService",
        ]
        .into_iter()
        .map(|service_id| {
            let scenarios = fargate_service_scenarios(&model, service_id, &default_fargate_scenarios_by_cluster);
            let distinct_scenarios: BTreeSet<Vec<(String, bool)>> =
                scenarios.iter().map(sorted_scenario_conditions).collect();
            assert_eq!(scenarios.len(), distinct_scenarios.len(), "{service_id} repeats a deployment: {scenarios:?}");
            (service_id, distinct_scenarios)
        })
        .collect();

        assert_eq!(
            fargate_scenarios,
            BTreeMap::from([
                ("OmittedPlacementService", BTreeSet::from([scenario(&[])])),
                ("ArnClusterService", BTreeSet::from([scenario(&[])])),
                ("EmptyStrategyService", BTreeSet::from([scenario(&[])])),
                ("ConditionalEmptyStrategyService", BTreeSet::from([scenario(&[("IsProduction", true)])])),
                ("RemovedLaunchTypeService", BTreeSet::from([scenario(&[("IsProduction", true)])])),
                ("Ec2LaunchTypeService", BTreeSet::new()),
                ("ParameterLaunchTypeService", BTreeSet::new()),
                ("ConditionalDefaultService", BTreeSet::from([scenario(&[("IsProduction", true)])])),
                ("ConditionalClusterService", BTreeSet::from([scenario(&[("IsProduction", true)])])),
                ("AllZeroDefaultService", BTreeSet::new()),
                ("GatedClusterService", BTreeSet::from([scenario(&[("HasCluster", true)])])),
                ("ExternalClusterService", BTreeSet::new()),
                ("DefaultClusterService", BTreeSet::new()),
                ("AssociationDefaultService", BTreeSet::from([scenario(&[("IsProduction", true)])])),
                ("DualSourceService", BTreeSet::new()),
                ("TwiceAssociatedService", BTreeSet::new()),
            ]),
            "a service that sets no placement uses the one default strategy of its declared cluster, in the \
             deployments that select the cluster, the default and its source"
        );
    }

    #[test]
    fn cluster_defaults_are_judged_only_in_deployments_no_conditional_association_can_redefine() {
        let preamble = "Conditions:
  A: !Equals [!Ref Environment, production]
  P: !Equals [!Ref Tier, gold]
Parameters:
  Environment: {Type: String}
  Tier: {Type: String}
  AsgProviderName: {Type: String}
  ExistingCluster: {Type: String}
Resources:
  ClusterX: {Type: AWS::ECS::Cluster}
  ServiceB:
    Type: AWS::ECS::Service
    Properties: {Cluster: !Ref ClusterB}
";
        let fargate_default_cluster_b = "  ClusterB:
    Type: AWS::ECS::Cluster
    Properties:
      ClusterName: shared-name
      DefaultCapacityProviderStrategy: [{CapacityProvider: FARGATE, Weight: 1}]
";
        let asg_association = |cluster: &str, condition: &str| {
            format!(
                "  Association:
    Type: AWS::ECS::ClusterCapacityProviderAssociations{condition}
    Properties:
      Cluster: {cluster}
      DefaultCapacityProviderStrategy: [{{CapacityProvider: !Ref AsgProviderName, Weight: 1}}]
"
            )
        };
        let cases = [
            (
                "literal name in one branch",
                format!("{fargate_default_cluster_b}{}", asg_association("!If [A, !Ref ClusterX, shared-name]", "")),
                BTreeMap::from([("ServiceB", BTreeSet::from([scenario(&[("A", true)])]))]),
            ),
            (
                "parameter in one branch",
                format!(
                    "{fargate_default_cluster_b}{}",
                    asg_association("!If [A, !Ref ClusterX, !Ref ExistingCluster]", "")
                ),
                BTreeMap::from([("ServiceB", BTreeSet::from([scenario(&[("A", true)])]))]),
            ),
            (
                "parameter in every deployment",
                format!("{fargate_default_cluster_b}{}", asg_association("!Ref ExistingCluster", "")),
                BTreeMap::from([("ServiceB", BTreeSet::new())]),
            ),
            (
                "the cluster itself in one branch",
                format!("{fargate_default_cluster_b}{}", asg_association("!If [A, !Ref ClusterB, !Ref ClusterX]", "")),
                BTreeMap::from([("ServiceB", BTreeSet::from([scenario(&[("A", false)])]))]),
            ),
            (
                "an association kept out by its own condition",
                format!("{fargate_default_cluster_b}{}", asg_association("!Ref ClusterB", "\n    Condition: P")),
                BTreeMap::from([("ServiceB", BTreeSet::from([scenario(&[("P", false)])]))]),
            ),
            (
                "two associations sparing the cluster under opposite values of one condition",
                format!(
                    "{fargate_default_cluster_b}  FirstAssociation:
    Type: AWS::ECS::ClusterCapacityProviderAssociations
    Properties:
      Cluster: !If [A, !Ref ClusterX, some-name]
      DefaultCapacityProviderStrategy: [{{CapacityProvider: !Ref AsgProviderName, Weight: 1}}]
  SecondAssociation:
    Type: AWS::ECS::ClusterCapacityProviderAssociations
    Properties:
      Cluster: !If [A, other-name, !Ref ClusterX]
      DefaultCapacityProviderStrategy: [{{CapacityProvider: !Ref AsgProviderName, Weight: 1}}]
"
                ),
                BTreeMap::from([("ServiceB", BTreeSet::new())]),
            ),
            (
                "an association naming each cluster in one branch",
                "  ClusterB: {Type: AWS::ECS::Cluster}
  ServiceX:
    Type: AWS::ECS::Service
    Properties: {Cluster: !Ref ClusterX}
  Association:
    Type: AWS::ECS::ClusterCapacityProviderAssociations
    Properties:
      Cluster: !If [A, !Ref ClusterX, !Ref ClusterB]
      DefaultCapacityProviderStrategy: [{CapacityProvider: FARGATE, Weight: 1}]
"
                .to_string(),
                BTreeMap::from([
                    ("ServiceB", BTreeSet::from([scenario(&[("A", false)])])),
                    ("ServiceX", BTreeSet::from([scenario(&[("A", true)])])),
                ]),
            ),
        ];

        for (case, resources, expected) in cases {
            let template = format!("{preamble}{resources}");
            let model = SemanticModel::from_bytes(template.as_bytes()).expect("template parses");
            let default_fargate_scenarios_by_cluster = default_fargate_scenarios_by_cluster(&model);
            let fargate_scenarios: BTreeMap<&str, BTreeSet<Vec<(String, bool)>>> = expected
                .keys()
                .map(|service_id| {
                    let scenarios =
                        fargate_service_scenarios(&model, service_id, &default_fargate_scenarios_by_cluster);
                    (*service_id, scenarios.iter().map(sorted_scenario_conditions).collect())
                })
                .collect();
            assert_eq!(fargate_scenarios, expected, "{case}");
        }
    }

    #[test]
    fn interface_groups_are_judged_against_their_own_interface_subnet_only() {
        let template = "Conditions:
  IsProduction: !Equals [!Ref Environment, production]
  Never: !Equals [always, never]
Parameters:
  Environment: {Type: String}
  SubnetId: {Type: AWS::EC2::Subnet::Id}
Resources:
  VpcA: {Type: AWS::EC2::VPC}
  VpcB: {Type: AWS::EC2::VPC}
  SubnetA:
    Type: AWS::EC2::Subnet
    Properties: {VpcId: !Ref VpcA}
  SecondSubnetA:
    Type: AWS::EC2::Subnet
    Properties: {VpcId: !Ref VpcA}
  SubnetB:
    Type: AWS::EC2::Subnet
    Properties: {VpcId: !Ref VpcB}
  SecurityGroupA:
    Type: AWS::EC2::SecurityGroup
    Properties: {VpcId: !Ref VpcA}
  SecurityGroupB:
    Type: AWS::EC2::SecurityGroup
    Properties: {VpcId: !Ref VpcB}
  SecondInterfaceSecurityGroupB:
    Type: AWS::EC2::SecurityGroup
    Properties: {VpcId: !GetAtt VpcB.VpcId}
  ProductionSecurityGroupB:
    Type: AWS::EC2::SecurityGroup
    Properties: {VpcId: !Ref VpcB}
  ConditionalMemberSecurityGroupB:
    Type: AWS::EC2::SecurityGroup
    Properties: {VpcId: !Ref VpcB}
  ConditionalInterfaceSecurityGroupB:
    Type: AWS::EC2::SecurityGroup
    Properties: {VpcId: !Ref VpcB}
  UnreachableSecurityGroupB:
    Type: AWS::EC2::SecurityGroup
    Properties: {VpcId: !Ref VpcB}
  InstanceLevelSecurityGroupB:
    Type: AWS::EC2::SecurityGroup
    Properties: {VpcId: !Ref VpcB}
  PerInterfaceGroupsLaunchTemplate:
    Type: AWS::EC2::LaunchTemplate
    Properties:
      LaunchTemplateData:
        NetworkInterfaces:
          - {DeviceIndex: 0, SubnetId: !Ref SubnetA, Groups: [!Ref SecurityGroupA, !Ref SecurityGroupB]}
          - {DeviceIndex: 1, SubnetId: !Ref SecondSubnetA, Groups: [!GetAtt SecondInterfaceSecurityGroupB.GroupId]}
  ConditionalGroupsLaunchTemplate:
    Type: AWS::EC2::LaunchTemplate
    Properties:
      LaunchTemplateData:
        NetworkInterfaces:
          - DeviceIndex: 0
            SubnetId: !Ref SubnetA
            Groups: !If [IsProduction, [!Ref ProductionSecurityGroupB], !Ref AWS::NoValue]
  ConditionalMemberLaunchTemplate:
    Type: AWS::EC2::LaunchTemplate
    Properties:
      LaunchTemplateData:
        NetworkInterfaces:
          - DeviceIndex: 0
            SubnetId: !Ref SubnetA
            Groups: [!If [IsProduction, !Ref ConditionalMemberSecurityGroupB, !Ref SecurityGroupA]]
  ConditionalInterfacesLaunchTemplate:
    Type: AWS::EC2::LaunchTemplate
    Properties:
      LaunchTemplateData:
        NetworkInterfaces: !If
          - IsProduction
          - - {DeviceIndex: 0, SubnetId: !Ref SubnetA, Groups: [!Ref ConditionalInterfaceSecurityGroupB]}
          - - {DeviceIndex: 0, SubnetId: !Ref SubnetB, Groups: [!Ref ConditionalInterfaceSecurityGroupB]}
  UnreachableGroupsLaunchTemplate:
    Type: AWS::EC2::LaunchTemplate
    Properties:
      LaunchTemplateData:
        NetworkInterfaces:
          - DeviceIndex: 0
            SubnetId: !Ref SubnetA
            Groups: !If [Never, [!Ref UnreachableSecurityGroupB], [!Ref SecurityGroupA]]
  ExistingSubnetLaunchTemplate:
    Type: AWS::EC2::LaunchTemplate
    Properties:
      LaunchTemplateData:
        NetworkInterfaces:
          - {DeviceIndex: 0, SubnetId: !Ref SubnetId, Groups: [!Ref SecurityGroupB]}
  InstanceLevelLaunchTemplate:
    Type: AWS::EC2::LaunchTemplate
    Properties:
      LaunchTemplateData:
        SecurityGroupIds: [!Ref InstanceLevelSecurityGroupB]
        NetworkInterfaces:
          - {DeviceIndex: 0, SubnetId: !Ref SubnetA}
";
        let model = SemanticModel::from_bytes(template.as_bytes()).expect("template parses");

        let diagnostics = launch_template_security_group_vpc_diagnostics(&model);

        assert!(diagnostics.iter().all(|diagnostic| diagnostic.rule_id == "E3714"), "{diagnostics:?}");
        assert_eq!(diagnostics.len(), 6, "each mismatch is reported once: {diagnostics:?}");
        assert_eq!(
            scenario_finding_keys(&diagnostics),
            BTreeSet::from([
                ("SecurityGroupB", "Properties.VpcId", scenario(&[]), (24, 18)),
                ("SecondInterfaceSecurityGroupB", "Properties.VpcId", scenario(&[]), (27, 18)),
                ("ProductionSecurityGroupB", "Properties.VpcId", scenario(&[("IsProduction", true)]), (30, 18)),
                ("ConditionalMemberSecurityGroupB", "Properties.VpcId", scenario(&[("IsProduction", true)]), (33, 18)),
                (
                    "ConditionalInterfaceSecurityGroupB",
                    "Properties.VpcId",
                    scenario(&[("IsProduction", true)]),
                    (36, 18)
                ),
                ("InstanceLevelSecurityGroupB", "Properties.VpcId", scenario(&[]), (42, 18)),
            ])
        );
    }
}

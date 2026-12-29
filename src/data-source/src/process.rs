use crate::SyncStats;
use crate::cfnlint_tables::GETATT_ADDITIONS_NAME;
use crate::codegen_schema_validator::retain_supported_schemas;
use crate::compiled_schema::keywords;
use crate::extensions::EXTENSION_MANIFEST_FILE;
use crate::types::PRIMARY_IDENTIFIER_OVERRIDES;
use log::{info, warn};
use rules::lookup_rule;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::Path;

pub(crate) const SYNC_PRUNING_REPORT_FILE: &str = "sync_pruning_report";
const EXTENSION_MANIFEST_SOURCE: &str = "extension_manifest";
const PROPERTY_TRANSFORM_SOURCE: &str = "property_transform";
const DEPENDENT_EXCLUDED_OVERRIDE_SOURCE: &str = "dependent_excluded_override";
const ABSENT_RESOURCE_TYPE_REASON: &str = "resource type is absent from downloaded schemas";
const ABSENT_EXTENSION_TARGET_REASON: &str = "extension target is absent from downloaded schema";
const ABSENT_PROPERTY_PATH_REASON: &str = "property path is absent from downloaded schema";

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
struct PrunedMapping {
    source: String,
    resource_type: String,
    mapping: String,
    reason: String,
}

#[derive(Debug, Default, Serialize)]
struct SyncPruningReport {
    pruned_mappings: Vec<PrunedMapping>,
}

impl SyncPruningReport {
    fn record(&mut self, pruned_mapping: PrunedMapping) {
        warn!(
            "Pruned stale {} mapping {} for {}: {}",
            pruned_mapping.source, pruned_mapping.mapping, pruned_mapping.resource_type, pruned_mapping.reason
        );
        self.pruned_mappings.push(pruned_mapping);
    }

    fn write(&mut self, path: &Path) -> anyhow::Result<()> {
        self.pruned_mappings.sort();
        let mut contents = serde_json::to_string_pretty(self)?;
        contents.push('\n');
        fs::write(path, contents)
            .map_err(|source| anyhow::anyhow!("failed to write pruning report {}: {source}", path.display()))
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ExtensionManifest {
    extensions: Vec<ExtensionManifestEntry>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ExtensionManifestEntry {
    resource_type: String,
    target_path: Vec<String>,
    rule_id: String,
    all_matches: bool,
    schema: serde_json::Value,
}

pub(crate) fn extension_rule_has_dedicated_implementation(rule_id: &str) -> bool {
    matches!(
        rule_id,
        "E3023"
            | "E3029"
            | "E3042"
            | "E3044"
            | "E3045"
            | "E3047"
            | "E3048"
            | "E3052"
            | "E3054"
            | "E3501"
            | "E3502"
            | "E3505"
            | "E3636"
            | "E3639"
            | "E3660"
            | "E3663"
            | "E3671"
            | "E3676"
            | "E3677"
            | "E3679"
            | "E3680"
            | "E3685"
            | "E3687"
            | "E3689"
            | "E3696"
            | "E3698"
            | "E3699"
            | "E3704"
            | "E3705"
            | "E3706"
            | "E3707"
            | "E3708"
            | "E3715"
            | "E3717"
            | "E3723"
            | "I3013"
            | "W3663"
            | "W3664"
            | "W3687"
            | "W3688"
            | "W3689"
            | "W3693"
            | "W3694"
    )
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SchemaTop {
    pub type_name: Option<String>,
    pub properties: Option<HashMap<String, serde_json::Value>>,
    pub required: Option<Vec<String>>,
    pub read_only_properties: Option<Vec<String>>,
    pub definitions: Option<HashMap<String, serde_json::Value>>,
}

pub(crate) fn resolve_schema(
    schema: &serde_json::Value,
    defs: Option<&HashMap<String, serde_json::Value>>,
    visited: &mut HashSet<String>,
) -> serde_json::Value {
    if let Some(ref_str) = schema.get("$ref").and_then(|v| v.as_str()) {
        if let Some(def_name) = ref_str.strip_prefix("#/definitions/") {
            if visited.contains(def_name) {
                return schema.clone();
            }
            if let Some(defs_map) = defs
                && let Some(def) = defs_map.get(def_name)
            {
                visited.insert(def_name.to_string());
                let resolved = resolve_schema(def, defs, visited);
                visited.remove(def_name);
                return resolved;
            }
        }
        return schema.clone();
    }
    schema.clone()
}

/// Extracts the primary type name from a JSON Schema `type` value: the string
/// itself for `"type": "string"`, and the first non-null member for a list such
/// as `["integer", "null"]` or `["object", "string"]`. A union names every form
/// the property accepts, so the first declared member is reported - the same
/// choice the schema validator makes when it resolves a compiled type.
fn extract_primary_type(v: &serde_json::Value) -> Option<String> {
    match v {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Array(arr) => arr.iter().filter_map(|v| v.as_str()).find(|s| *s != "null").map(String::from),
        _ => None,
    }
}

/// The primary type of the property at a dot-separated path such as
/// `Endpoint.Address`, following `$ref` chains at every hop. `None` when a hop
/// does not exist, is not an object with properties, or the leaf declares no type.
fn resolve_attribute_path_type(
    properties: Option<&HashMap<String, serde_json::Value>>,
    defs: Option<&HashMap<String, serde_json::Value>>,
    path: &str,
) -> Option<String> {
    let mut parts = path.split('.');
    let mut node = resolve_schema(properties?.get(parts.next()?)?, defs, &mut HashSet::new());
    for part in parts {
        let child = node.get("properties")?.get(part)?;
        node = resolve_schema(child, defs, &mut HashSet::new());
    }
    node.get("type").and_then(extract_primary_type)
}

/// The allowed values for a property: its `enum`, or - when the provider marks
/// the values as matched case-insensitively - its `enumCaseInsensitive`. The two
/// keywords describe one value set in two comparison modes, so a property never
/// carries both.
fn extract_property_enum(resolved: &serde_json::Value) -> Option<Vec<serde_json::Value>> {
    for keyword in ["enum", "enumCaseInsensitive"] {
        if let Some(values) = resolved.get(keyword).and_then(|v| v.as_array())
            && !values.is_empty()
        {
            return Some(values.clone());
        }
    }
    None
}

/// A numeric bound in canonical JSON form: a whole number written as a float
/// (`1.0`) becomes the integer `1`, so a bound reads the same regardless of how
/// the provider schema spelled it and matches the form the runtime derivation
/// produces from its floating-point bounds.
fn canonical_number(value: &serde_json::Value) -> serde_json::Value {
    let Some(number) = value.as_number() else {
        return value.clone();
    };
    if !number.is_f64() {
        return value.clone();
    }
    match number.as_f64() {
        Some(f) if f.fract() == 0.0 && f >= i64::MIN as f64 && f <= i64::MAX as f64 => {
            serde_json::Value::from(f as i64)
        }
        _ => value.clone(),
    }
}

fn hoist_extension_definitions(
    resource_schema: &mut serde_json::Value,
    fragment: &mut serde_json::Value,
    type_name: &str,
) -> anyhow::Result<()> {
    let Some(fragment_definitions) = fragment.as_object_mut().and_then(|members| members.remove("definitions")) else {
        return Ok(());
    };
    let fragment_definitions = fragment_definitions
        .as_object()
        .ok_or_else(|| anyhow::anyhow!("{type_name}: extension definitions must be an object"))?;
    if resource_schema.get("definitions").is_none() {
        resource_schema["definitions"] = serde_json::Value::Object(serde_json::Map::new());
    }
    let root_definitions = resource_schema
        .get_mut("definitions")
        .and_then(serde_json::Value::as_object_mut)
        .ok_or_else(|| anyhow::anyhow!("{type_name}: resource definitions must be an object"))?;
    for (name, definition) in fragment_definitions {
        if let Some(existing) = root_definitions.get(name) {
            anyhow::ensure!(
                existing == definition,
                "{type_name}: extension definition '{name}' conflicts with the resource schema"
            );
        } else {
            root_definitions.insert(name.clone(), definition.clone());
        }
    }
    Ok(())
}

fn json_pointer_segment(segment: &str) -> String {
    segment.replace('~', "~0").replace('/', "~1")
}

enum ExtensionTarget {
    Present(String),
    Absent,
}

fn extension_target_pointer(schema: &serde_json::Value, target_path: &[String]) -> anyhow::Result<ExtensionTarget> {
    let mut pointer = String::new();
    let mut visited_refs = HashSet::new();
    for segment in target_path {
        let Some(mut current) = schema.pointer(&pointer) else {
            return Ok(ExtensionTarget::Absent);
        };
        loop {
            let current_object = current
                .as_object()
                .ok_or_else(|| anyhow::anyhow!("extension target intermediate '{pointer}' is not a schema object"))?;
            let Some(reference_value) = current_object.get("$ref") else {
                break;
            };
            let reference = reference_value
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("extension target reference at '{pointer}' must be a string"))?;
            let reference_pointer = reference
                .strip_prefix('#')
                .filter(|value| value.starts_with('/'))
                .ok_or_else(|| anyhow::anyhow!("unsupported extension target reference '{reference}'"))?;
            anyhow::ensure!(visited_refs.insert(reference_pointer.to_string()), "cyclic extension target reference");
            pointer = reference_pointer.to_string();
            current = schema
                .pointer(&pointer)
                .ok_or_else(|| anyhow::anyhow!("extension target reference '{reference}' does not exist"))?;
        }
        pointer.push('/');
        if segment == "*" {
            pointer.push_str("items");
        } else {
            pointer.push_str("properties/");
            pointer.push_str(&json_pointer_segment(segment));
        }
    }

    let Some(mut current) = schema.pointer(&pointer) else {
        return Ok(ExtensionTarget::Absent);
    };
    while let Some(reference_value) = current.get("$ref") {
        let reference = reference_value
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("extension target reference at '{pointer}' must be a string"))?;
        let reference_pointer = reference
            .strip_prefix('#')
            .filter(|value| value.starts_with('/'))
            .ok_or_else(|| anyhow::anyhow!("unsupported extension target reference '{reference}'"))?;
        anyhow::ensure!(visited_refs.insert(reference_pointer.to_string()), "cyclic extension target reference");
        pointer = reference_pointer.to_string();
        current = schema
            .pointer(&pointer)
            .ok_or_else(|| anyhow::anyhow!("extension target reference '{reference}' does not exist"))?;
    }
    Ok(ExtensionTarget::Present(pointer))
}

/// Promotes exact constraints for one property throughout an extension fragment.
/// Some extension rules normalize selectors before evaluating their JSON Schema;
/// compiled fragments preserve that behavior with the case-insensitive enum keyword.
fn promote_property_constraints_to_case_insensitive(
    schema: &mut serde_json::Value,
    property_name: &str,
) -> anyhow::Result<usize> {
    let mut promoted = 0;
    match schema {
        serde_json::Value::Object(object) => {
            if let Some(property_schema) = object
                .get_mut(keywords::PROPERTIES)
                .and_then(serde_json::Value::as_object_mut)
                .and_then(|properties| properties.get_mut(property_name))
                .and_then(serde_json::Value::as_object_mut)
            {
                let exact_const = property_schema.remove(keywords::CONST);
                let exact_enum = property_schema.remove(keywords::ENUM);
                anyhow::ensure!(
                    !(exact_const.is_some() && exact_enum.is_some()),
                    "property '{property_name}' contains both const and enum constraints"
                );
                let values = match (exact_const, exact_enum) {
                    (Some(value), _) => {
                        anyhow::ensure!(
                            value.as_str().is_some(),
                            "property '{property_name}' const constraint must be a string"
                        );
                        Some(serde_json::Value::Array(vec![value]))
                    }
                    (None, Some(values)) => {
                        anyhow::ensure!(
                            values.as_array().is_some_and(|entries| {
                                !entries.is_empty() && entries.iter().all(|entry| entry.as_str().is_some())
                            }),
                            "property '{property_name}' enum constraint must contain non-empty strings"
                        );
                        Some(values)
                    }
                    (None, None) => None,
                };
                let existing = property_schema.get(keywords::ENUM_CASE_INSENSITIVE);
                if let Some(existing) = existing {
                    anyhow::ensure!(
                        values.is_none(),
                        "property '{property_name}' contains both exact and case-insensitive constraints"
                    );
                    anyhow::ensure!(
                        existing.as_array().is_some_and(|entries| {
                            !entries.is_empty() && entries.iter().all(|entry| entry.as_str().is_some())
                        }),
                        "property '{property_name}' case-insensitive enum constraint must contain non-empty strings"
                    );
                    promoted += 1;
                } else if let Some(values) = values {
                    property_schema.insert(keywords::ENUM_CASE_INSENSITIVE.to_string(), values);
                    promoted += 1;
                }
            }
            for value in object.values_mut() {
                promoted += promote_property_constraints_to_case_insensitive(value, property_name)?;
            }
        }
        serde_json::Value::Array(array) => {
            for value in array {
                promoted += promote_property_constraints_to_case_insensitive(value, property_name)?;
            }
        }
        _ => {}
    }
    Ok(promoted)
}

fn promote_property_patterns_to_case_insensitive(
    schema: &mut serde_json::Value,
    property_name: &str,
) -> anyhow::Result<usize> {
    let mut promoted = 0;
    match schema {
        serde_json::Value::Object(object) => {
            if let Some(property_schema) = object
                .get_mut(keywords::PROPERTIES)
                .and_then(serde_json::Value::as_object_mut)
                .and_then(|properties| properties.get_mut(property_name))
                .and_then(serde_json::Value::as_object_mut)
                && let Some(pattern) = property_schema.get_mut(keywords::PATTERN)
            {
                let pattern = pattern
                    .as_str()
                    .ok_or_else(|| anyhow::anyhow!("property '{property_name}' pattern constraint must be a string"))?
                    .to_string();
                anyhow::ensure!(!pattern.is_empty(), "property '{property_name}' pattern constraint must not be empty");
                if !(pattern.starts_with("(?i:") && pattern.ends_with(')')) {
                    property_schema
                        .insert(keywords::PATTERN.to_string(), serde_json::Value::String(format!("(?i:{pattern})")));
                }
                promoted += 1;
            }
            for value in object.values_mut() {
                promoted += promote_property_patterns_to_case_insensitive(value, property_name)?;
            }
        }
        serde_json::Value::Array(array) => {
            for value in array {
                promoted += promote_property_patterns_to_case_insensitive(value, property_name)?;
            }
        }
        _ => {}
    }
    Ok(promoted)
}

fn preserve_extension_rule_preprocessing(entry: &mut ExtensionManifestEntry) -> anyhow::Result<()> {
    let promoted = match entry.rule_id.as_str() {
        "E3682" | "E3691" => {
            let exact = promote_property_constraints_to_case_insensitive(&mut entry.schema, "Engine")?;
            exact + promote_property_patterns_to_case_insensitive(&mut entry.schema, "Engine")?
        }
        _ => return Ok(()),
    };
    anyhow::ensure!(
        promoted > 0,
        "{}: extension rule '{}' contains no Engine selector constraints",
        entry.resource_type,
        entry.rule_id
    );
    Ok(())
}

fn apply_extension_fragment(
    resource_schema: &mut serde_json::Value,
    entry: &mut ExtensionManifestEntry,
    target_pointer: &str,
) -> anyhow::Result<()> {
    hoist_extension_definitions(resource_schema, &mut entry.schema, &entry.resource_type)?;
    let fragment = entry
        .schema
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("{}: extension fragment must be a schema object", entry.resource_type))?;
    anyhow::ensure!(
        !fragment.contains_key(keywords::DIAGNOSTIC_RULE),
        "{}: extension fragment uses reserved metadata keyword '{}'",
        entry.resource_type,
        keywords::DIAGNOSTIC_RULE
    );
    fragment.insert(
        keywords::DIAGNOSTIC_RULE.to_string(),
        serde_json::json!({ "ruleId": entry.rule_id.clone(), "allMatches": entry.all_matches }),
    );
    let target =
        resource_schema.pointer_mut(target_pointer).and_then(serde_json::Value::as_object_mut).ok_or_else(|| {
            anyhow::anyhow!("{}: extension target '{target_pointer}' is not a schema object", entry.resource_type)
        })?;
    let all_of = target.entry("allOf").or_insert_with(|| serde_json::Value::Array(Vec::new()));
    all_of
        .as_array_mut()
        .ok_or_else(|| anyhow::anyhow!("{}: extension target allOf is not an array", entry.resource_type))?
        .push(std::mem::take(&mut entry.schema));
    Ok(())
}

fn extension_mapping_name(entry: &ExtensionManifestEntry) -> String {
    let target = if entry.target_path.is_empty() { "<root>".to_string() } else { entry.target_path.join(".") };
    format!("{}@{target}", entry.rule_id)
}

fn apply_targeted_extensions(
    raw_schemas: &mut HashMap<String, serde_json::Value>,
    manifest: &mut ExtensionManifest,
    pruning_report: &mut SyncPruningReport,
) -> anyhow::Result<usize> {
    let mut applied_extensions = 0;
    for entry in &mut manifest.extensions {
        anyhow::ensure!(lookup_rule(&entry.rule_id).is_some(), "extension rule '{}' is not registered", entry.rule_id);
        if entry.resource_type == "*"
            || entry.schema.get("cfnGather").is_some()
            || extension_rule_has_dedicated_implementation(&entry.rule_id)
        {
            continue;
        }
        let Some(resource_schema) = raw_schemas.get_mut(&entry.resource_type) else {
            pruning_report.record(PrunedMapping {
                source: EXTENSION_MANIFEST_SOURCE.to_string(),
                resource_type: entry.resource_type.clone(),
                mapping: extension_mapping_name(entry),
                reason: ABSENT_RESOURCE_TYPE_REASON.to_string(),
            });
            continue;
        };
        let target_pointer = match extension_target_pointer(resource_schema, &entry.target_path)? {
            ExtensionTarget::Present(pointer) => pointer,
            ExtensionTarget::Absent => {
                pruning_report.record(PrunedMapping {
                    source: EXTENSION_MANIFEST_SOURCE.to_string(),
                    resource_type: entry.resource_type.clone(),
                    mapping: extension_mapping_name(entry),
                    reason: ABSENT_EXTENSION_TARGET_REASON.to_string(),
                });
                continue;
            }
        };
        preserve_extension_rule_preprocessing(entry)?;
        apply_extension_fragment(resource_schema, entry, &target_pointer)?;
        applied_extensions += 1;
    }
    Ok(applied_extensions)
}

/// Process schemas: load the (already-patched) raw schemas, apply extension
/// fragments, then generate shared metadata files consumed by all engine crates.
pub fn process_schemas(upstream_dir: &Path, generated_dir: &Path, handwritten_dir: &Path) -> anyhow::Result<SyncStats> {
    process_with_baseline(
        upstream_dir,
        generated_dir,
        handwritten_dir,
        &generated_dir.join("schema-validator/compiled_schemas.json"),
    )
}

pub(crate) fn process_with_baseline(
    upstream_dir: &Path,
    generated_dir: &Path,
    handwritten_dir: &Path,
    baseline: &Path,
) -> anyhow::Result<SyncStats> {
    let mut stats = SyncStats::default();
    let schema_source = crate::schema::schema_dir(upstream_dir);
    if !schema_source.exists() {
        anyhow::bail!("Schema directory not found: {}\nRun sync first.", schema_source.display());
    }
    let data_dir = generated_dir.join("data");
    fs::create_dir_all(&data_dir)?;

    let mut raw_schemas: HashMap<String, serde_json::Value> = HashMap::new();
    for entry in fs::read_dir(&schema_source)? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let content = fs::read_to_string(&path)?;
        // These are our own downloaded schema files - a parse failure means a
        // corrupt download, not an optional file, so surface it rather than
        // silently dropping a resource type.
        let json: serde_json::Value = serde_json::from_str(&content)
            .map_err(|e| anyhow::anyhow!("failed to parse schema {}: {}", path.display(), e))?;
        let Some(type_name) = json.get("typeName").and_then(|v| v.as_str()) else {
            anyhow::bail!("schema {} has no 'typeName'", path.display());
        };
        raw_schemas.insert(type_name.to_string(), json);
    }
    anyhow::ensure!(!raw_schemas.is_empty(), "no schemas loaded from {}", schema_source.display());
    info!("Loaded {} raw schemas", raw_schemas.len());

    // The downloaded schemas contain provider patches from the enhanced archive.
    // Rule-source JSON Schema extensions are applied below at the exact paths
    // declared by their owning rules. Cross-resource gather schemas are generated
    // separately because they require template reference context at runtime.
    let extensions_dir = upstream_dir.join("extensions");
    anyhow::ensure!(extensions_dir.is_dir(), "Required extensions directory not found: {}", extensions_dir.display());
    let manifest_path = extensions_dir.join(EXTENSION_MANIFEST_FILE);
    let mut manifest: ExtensionManifest = serde_json::from_slice(
        &fs::read(&manifest_path)
            .map_err(|source| anyhow::anyhow!("failed to read {}: {source}", manifest_path.display()))?,
    )?;
    let mut pruning_report = SyncPruningReport::default();
    let applied_extensions = apply_targeted_extensions(&mut raw_schemas, &mut manifest, &mut pruning_report)?;
    anyhow::ensure!(applied_extensions > 0, "extension manifest applied no schemas");
    info!("Applied {} targeted extension schemas", applied_extensions);

    let case_insensitive_enums = promote_uppercase_transformed_enums(&mut raw_schemas, &mut pruning_report)?;
    info!("Promoted {} transformed enums to case-insensitive matching", case_insensitive_enums);

    // Run after the extension merge: some dependentExcluded constraints arrive as
    // extension fragments (the same fragments that back a dedicated engine rule),
    // so stripping them earlier would miss them and leave a duplicate finding.
    let stripped = strip_superseded_dependent_excluded(&mut raw_schemas, handwritten_dir, &mut pruning_report)?;
    if stripped > 0 {
        info!("Stripped {} dependentExcluded entries superseded by dedicated engine rules", stripped);
    }

    let mut known_types: BTreeSet<String> = raw_schemas.keys().cloned().collect();
    let deferred = retain_supported_schemas(&mut raw_schemas, baseline)?;
    for (resource_type, reasons) in deferred {
        for reason in reasons {
            pruning_report.record(PrunedMapping {
                source: "schema_compiler".into(),
                resource_type: resource_type.clone(),
                mapping: "conditional schema".into(),
                reason,
            });
        }
    }

    let mut schemas: HashMap<String, (String, SchemaTop)> = HashMap::new();
    for (type_name, json) in &raw_schemas {
        let content = serde_json::to_string(json)?;
        let schema: SchemaTop = serde_json::from_value(json.clone())
            .map_err(|e| anyhow::anyhow!("failed to deserialize schema for {}: {}", type_name, e))?;
        schemas.insert(type_name.clone(), (content, schema));
    }
    info!("Parsed {} schemas for metadata generation", schemas.len());

    let patched_dir = generated_dir.join("patched_schemas");
    fs::create_dir_all(&patched_dir)?;
    let mut written = HashSet::new();
    for (type_name, json) in &raw_schemas {
        let path = patched_dir.join(format!("{}.json", type_name.replace("::", "-").to_lowercase()));
        fs::write(&path, serde_json::to_string_pretty(json)?)?;
        written.insert(path);
        stats.files_written += 1;
    }
    // Offline generation reuses this directory. A previously removed schema must not re-enter
    // the compiler after it has disappeared from the admitted resource metadata.
    for entry in fs::read_dir(&patched_dir)? {
        let path = entry?.path();
        if path.extension().is_some_and(|extension| extension == "json") && !written.contains(&path) {
            fs::remove_file(path)?;
        }
    }
    info!("Wrote {} patched schemas to patched_schemas/", raw_schemas.len());

    fs::write(data_dir.join("schema_metadata.json"), generate_schema_metadata(&schemas, &raw_schemas))?;
    // getatt_additions is a raw intermediate extracted from cfn-lint during sync
    // (into upstream_dir) and folded into getatt_attributes here; getatt_return_type_overrides
    // is a hand-maintained correction (CloudFormation stringifies some GetAtt
    // values) that has no cfn-lint equivalent.
    let (mut getatt_additions, getatt_pruned_mappings) = read_getatt_additions(upstream_dir)?;
    for pruned_mapping in getatt_pruned_mappings {
        pruning_report.record(pruned_mapping);
    }
    let mut getatt_return_overrides = read_getatt_return_type_overrides(handwritten_dir)?;
    getatt_additions.retain(|name, _| !known_types.contains(name) || raw_schemas.contains_key(name));
    getatt_return_overrides.retain(|name, _| !known_types.contains(name) || raw_schemas.contains_key(name));
    fs::write(
        data_dir.join("getatt_attributes.json"),
        generate_getatt_data(&schemas, &getatt_additions, &getatt_return_overrides),
    )?;
    // Union the schema-derived types with the per-region known types. Some types
    // CloudFormation accepts (e.g. AWS::CDK::Metadata) have no provider schema but
    // appear only in the per-region type maps. The single `known_resource_types`
    // set is the source of truth
    let region_types = read_region_resource_types_union(&data_dir)?;
    known_types.extend(region_types);
    let known_types_sorted: Vec<String> = known_types.into_iter().collect();
    fs::write(
        data_dir.join("known_resource_types.json"),
        serde_json::to_string_pretty(&serde_json::json!({"known_resource_types": known_types_sorted}))?,
    )?;
    fs::write(data_dir.join("primary_identifiers.json"), generate_primary_identifiers(&raw_schemas))?;
    fs::write(data_dir.join("resource_lifecycle.json"), generate_resource_lifecycle(&raw_schemas))?;
    let pruned_mapping_count = pruning_report.pruned_mappings.len();
    stats.files_written += 5;
    pruning_report.write(&data_dir.join(format!("{SYNC_PRUNING_REPORT_FILE}.json")))?;
    stats.files_written += 1;
    stats.files_skipped += pruned_mapping_count;
    info!(
        "Wrote schema_metadata, getatt_attributes, known_resource_types, primary_identifiers, resource_lifecycle, \
         sync_pruning_report -> data/"
    );

    info!("Schema processing complete: {} files written", stats.files_written);
    Ok(stats)
}

/// Reads `data_dir/region_resource_types.json` (produced by the sync phase from
/// the upstream per-region provider files) and returns the union of every
/// resource-type key across all regions.
///
/// The returned set is intentionally region-agnostic: callers (the
/// `known_resource_types` writer in this module, and downstream the engine
/// resource-type rule) only need to know whether a type is valid in *any*
/// region.
fn read_region_resource_types_union(data_dir: &Path) -> anyhow::Result<BTreeSet<String>> {
    let region_file = data_dir.join("region_resource_types.json");
    let content = fs::read_to_string(&region_file)
        .map_err(|source| anyhow::anyhow!("failed to read required {}: {}", region_file.display(), source))?;
    let parsed: serde_json::Value = serde_json::from_str(&content)?;
    let regions = parsed
        .get("region_resource_types")
        .and_then(|v| v.as_object())
        .ok_or_else(|| anyhow::anyhow!("{}: missing 'region_resource_types' object", region_file.display()))?;
    let mut union: BTreeSet<String> = BTreeSet::new();
    anyhow::ensure!(!regions.is_empty(), "{}: region_resource_types must not be empty", region_file.display());
    for (region, type_map) in regions {
        let type_obj = type_map.as_object().ok_or_else(|| {
            anyhow::anyhow!("{}: region '{}' resource types must be an object", region_file.display(), region)
        })?;
        anyhow::ensure!(
            !type_obj.is_empty(),
            "{}: region '{}' resource types must not be empty",
            region_file.display(),
            region
        );
        for type_name in type_obj.keys() {
            union.insert(type_name.clone());
        }
    }
    anyhow::ensure!(!union.is_empty(), "{} contains no resource types", region_file.display());
    info!("Collected {} unique resource types across regions for known_resource_types union", union.len());
    Ok(union)
}

/// Generates per-resource-type metadata: property names, types, required fields,
/// enums, scalar constraints, and inter-property dependencies (dependentRequired, etc.).
fn generate_schema_metadata(
    schemas: &HashMap<String, (String, SchemaTop)>,
    raw_schemas: &HashMap<String, serde_json::Value>,
) -> String {
    let mut meta: BTreeMap<String, serde_json::Value> = BTreeMap::new();
    for (tn, (_, s)) in schemas {
        let raw = raw_schemas.get(tn);
        let obj = build_property_schema_obj(s.properties.as_ref(), s.required.as_ref(), s.definitions.as_ref(), raw);
        meta.insert(tn.clone(), obj);
    }
    serde_json::to_string_pretty(&serde_json::json!({"schema_metadata": meta})).unwrap()
}

/// Builds the metadata object for a resource type's top-level properties: the
/// sorted property names, the required list, each property's primary type and
/// allowed values, each property's own scalar constraints, and the schema-level
/// dependency groups.
///
/// Only the resource's top-level properties are described. The nested shape
/// (object sub-properties, array items) is enforced by the schema validator from
/// the compiled schemas, which keep shared definitions by reference; repeating it
/// here would inline every definition at every use site for no runtime reader.
fn build_property_schema_obj(
    properties: Option<&HashMap<String, serde_json::Value>>,
    required: Option<&Vec<String>>,
    defs: Option<&HashMap<String, serde_json::Value>>,
    raw: Option<&serde_json::Value>,
) -> serde_json::Value {
    let mut props: Vec<String> = properties.map(|p| p.keys().cloned().collect()).unwrap_or_default();
    props.sort();
    let req: Vec<String> = required.cloned().unwrap_or_default();
    let mut pt: BTreeMap<String, String> = BTreeMap::new();
    let mut pe: BTreeMap<String, Vec<serde_json::Value>> = BTreeMap::new();
    let mut pc: BTreeMap<String, serde_json::Value> = BTreeMap::new();

    if let Some(p) = properties {
        for (pn, ps) in p {
            let r = resolve_schema(ps, defs, &mut HashSet::new());
            if let Some(t) = r.get("type").and_then(extract_primary_type) {
                pt.insert(pn.clone(), t);
            }
            if let Some(e) = extract_property_enum(&r) {
                pe.insert(pn.clone(), e);
            }
            let constraints = extract_property_constraints(&r);
            if !constraints.is_null() {
                pc.insert(pn.clone(), constraints);
            }
        }
    }

    let mut obj = serde_json::json!({"properties": props, "required": req, "property_types": pt, "property_enums": pe});
    if !pc.is_empty() {
        obj["property_constraints"] = serde_json::json!(pc);
    }
    if let Some(r) = raw {
        if let Some(de) = r.get("dependentExcluded") {
            obj["dependent_excluded"] = de.clone();
        }
        if let Some(dr) = r.get("dependentRequired") {
            obj["dependent_required"] = dr.clone();
        }
        if let Some(ro) = r.get("requiredOr") {
            obj["required_or"] = ro.clone();
        }
        if let Some(rx) = r.get("requiredXor") {
            obj["required_xor"] = rx.clone();
        }
    }
    obj
}

/// The scalar constraints a resolved property definition states about its own
/// value: pattern, numeric bounds, length and item-count bounds, format, and
/// `uniqueItems` when set. Returns `Null` when the property states none.
fn extract_property_constraints(resolved: &serde_json::Value) -> serde_json::Value {
    let obj = match resolved.as_object() {
        Some(o) => o,
        None => return serde_json::Value::Null,
    };
    let mut c = serde_json::Map::new();

    for &key in &["pattern", "minLength", "maxLength", "minItems", "maxItems", "format"] {
        if let Some(v) = obj.get(key) {
            c.insert(key.to_string(), v.clone());
        }
    }
    for &key in &["minimum", "maximum"] {
        if let Some(v) = obj.get(key) {
            c.insert(key.to_string(), canonical_number(v));
        }
    }
    if obj.get("uniqueItems").and_then(|v| v.as_bool()) == Some(true) {
        c.insert("uniqueItems".to_string(), serde_json::Value::Bool(true));
    }

    if c.is_empty() { serde_json::Value::Null } else { serde_json::Value::Object(c) }
}

/// Generates GetAtt attribute names and types per resource type from readOnlyProperties.
fn generate_getatt_data(
    schemas: &HashMap<String, (String, SchemaTop)>,
    additions: &BTreeMap<String, Vec<String>>,
    return_type_overrides: &BTreeMap<String, BTreeMap<String, String>>,
) -> String {
    let mut attrs: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut attr_types: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    for (tn, (_, s)) in schemas {
        let mut ta = Vec::new();
        if let Some(ref ro) = s.read_only_properties {
            for p in ro {
                if let Some(a) = p.strip_prefix("/properties/") {
                    ta.push(a.replace('/', "."));
                }
            }
        }
        // Return types for every top-level property, plus every nested readOnly
        // attribute path - both drive output string-type and property type-mismatch
        // checks. Attribute validity uses getatt_attributes (readOnly only), not
        // this map. Types are resolved the way the schema validator resolves
        // them: through `$ref` chains, and to the first declared member of a
        // union, so an attribute whose type lives in a shared definition is typed
        // exactly like one declared inline.
        let mut tt = BTreeMap::new();
        let defs = s.definitions.as_ref();
        if let Some(ps) = &s.properties {
            for (pn, pd) in ps {
                let resolved = resolve_schema(pd, defs, &mut HashSet::new());
                if let Some(t) = resolved.get("type").and_then(extract_primary_type) {
                    tt.insert(pn.clone(), t);
                }
            }
        }
        for attr in ta.iter().filter(|attr| attr.contains('.')) {
            if let Some(t) = resolve_attribute_path_type(s.properties.as_ref(), defs, attr) {
                tt.insert(attr.clone(), t);
            }
        }
        if !ta.is_empty() {
            ta.sort();
            attrs.insert(tn.clone(), ta);
        }
        if !tt.is_empty() {
            attr_types.insert(tn.clone(), tt);
        }
    }
    // Extend the schema-derived readOnly attributes with the broader set of
    // attributes CloudFormation actually exposes for Fn::GetAtt (writable
    // properties surfaced as attributes on older resource types), so attribute
    // validity matches what CloudFormation accepts.
    for (type_name, extra_attrs) in additions {
        let valid_attrs = attrs.entry(type_name.clone()).or_default();
        valid_attrs.extend(extra_attrs.iter().cloned());
        valid_attrs.sort();
        valid_attrs.dedup();
    }
    // Apply explicit GetAtt-return-type overrides for attributes whose GetAtt
    // value type differs from the declared property type.
    for (type_name, attr_overrides) in return_type_overrides {
        let type_map = attr_types.entry(type_name.clone()).or_default();
        for (attr, ret_type) in attr_overrides {
            type_map.insert(attr.clone(), ret_type.clone());
        }
    }
    serde_json::to_string_pretty(&serde_json::json!({"getatt_attributes": attrs, "getatt_attribute_types": attr_types}))
        .unwrap()
}

fn follow_local_schema_refs(schema: &serde_json::Value, pointer: &str) -> anyhow::Result<String> {
    let mut current_pointer = pointer.to_string();
    let mut visited = HashSet::new();
    loop {
        anyhow::ensure!(
            visited.insert(current_pointer.clone()),
            "cyclic local schema reference at '{current_pointer}'"
        );
        let current = schema
            .pointer(&current_pointer)
            .ok_or_else(|| anyhow::anyhow!("local schema reference target '{current_pointer}' does not exist"))?;
        let Some(reference_value) = current.get("$ref") else {
            return Ok(current_pointer);
        };
        let reference = reference_value
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("local schema reference at '{current_pointer}' must be a string"))?;
        current_pointer = reference
            .strip_prefix('#')
            .filter(|reference_pointer| reference_pointer.starts_with('/'))
            .ok_or_else(|| anyhow::anyhow!("unsupported local schema reference '{reference}'"))?
            .to_string();
    }
}

fn transformed_property_schema_pointer(
    schema: &serde_json::Value,
    transformed_path: &str,
) -> anyhow::Result<Option<String>> {
    let property_path = transformed_path
        .strip_prefix("/properties/")
        .or_else(|| transformed_path.strip_prefix("properties/"))
        .ok_or_else(|| {
            anyhow::anyhow!(
                "propertyTransform path '{transformed_path}' must start with 'properties/' with an optional leading slash"
            )
        })?;
    anyhow::ensure!(!property_path.is_empty(), "propertyTransform path must name a property");
    let segments: Vec<&str> = property_path.split('/').collect();
    anyhow::ensure!(
        segments.iter().all(|segment| !segment.is_empty()),
        "propertyTransform path '{transformed_path}' contains an empty segment"
    );

    let mut pointer = String::new();
    for segment in segments {
        pointer = follow_local_schema_refs(schema, &pointer)?;
        anyhow::ensure!(
            schema.pointer(&pointer).is_some_and(serde_json::Value::is_object),
            "propertyTransform intermediate '{pointer}' is not a schema object"
        );
        if segment == "*" {
            pointer.push_str("/items");
        } else {
            let escaped = segment.replace('~', "~0").replace('/', "~1");
            pointer.push_str("/properties/");
            pointer.push_str(&escaped);
        }
        if schema.pointer(&pointer).is_none() {
            return Ok(None);
        }
    }
    follow_local_schema_refs(schema, &pointer).map(Some)
}

fn promote_uppercase_transformed_enums(
    raw_schemas: &mut HashMap<String, serde_json::Value>,
    pruning_report: &mut SyncPruningReport,
) -> anyhow::Result<usize> {
    let mut promoted = 0;
    for (type_name, schema) in raw_schemas {
        let Some(transform_value) = schema.get("propertyTransform") else {
            continue;
        };
        let transforms = transform_value
            .as_object()
            .ok_or_else(|| anyhow::anyhow!("resource type '{type_name}' propertyTransform must be an object"))?;
        let mut transformed_paths = Vec::new();
        for (path, transform) in transforms {
            let expression = transform.as_str().ok_or_else(|| {
                anyhow::anyhow!(
                    "resource type '{type_name}' propertyTransform expression must be a string for '{path}'"
                )
            })?;
            if expression.starts_with("$uppercase(") {
                transformed_paths.push(path.clone());
            }
        }

        let mut enum_pointers = BTreeSet::new();
        for transformed_path in transformed_paths {
            let Some(pointer) = transformed_property_schema_pointer(schema, &transformed_path)? else {
                schema
                    .get_mut("propertyTransform")
                    .and_then(serde_json::Value::as_object_mut)
                    .ok_or_else(|| {
                        anyhow::anyhow!("resource type '{type_name}' propertyTransform changed while pruning")
                    })?
                    .remove(&transformed_path);
                pruning_report.record(PrunedMapping {
                    source: PROPERTY_TRANSFORM_SOURCE.to_string(),
                    resource_type: type_name.clone(),
                    mapping: transformed_path,
                    reason: ABSENT_PROPERTY_PATH_REASON.to_string(),
                });
                continue;
            };
            let property = schema.pointer(&pointer).ok_or_else(|| {
                anyhow::anyhow!("resource type '{type_name}' has no schema at transformed path '{pointer}'")
            })?;
            anyhow::ensure!(
                property.is_object(),
                "resource type '{type_name}' propertyTransform target '{pointer}' is not a schema object"
            );
            if property.get("enum").is_some() || property.get("enumCaseInsensitive").is_some() {
                enum_pointers.insert(pointer);
            }
        }

        for pointer in enum_pointers {
            let property = schema
                .pointer_mut(&pointer)
                .and_then(serde_json::Value::as_object_mut)
                .ok_or_else(|| anyhow::anyhow!("resource type '{type_name}' has no schema object at '{pointer}'"))?;
            let exact_values = property.get("enum").cloned();
            let case_insensitive_values = property.get("enumCaseInsensitive").cloned();
            anyhow::ensure!(
                !(exact_values.is_some() && case_insensitive_values.is_some()),
                "resource type '{type_name}' property '{pointer}' contains both enum forms"
            );
            let values = exact_values.as_ref().or(case_insensitive_values.as_ref()).ok_or_else(|| {
                anyhow::anyhow!("resource type '{type_name}' property '{pointer}' has no enum values")
            })?;
            anyhow::ensure!(
                values.as_array().is_some_and(|entries| {
                    !entries.is_empty() && entries.iter().all(|entry| entry.as_str().is_some())
                }),
                "resource type '{type_name}' property '{pointer}' must contain a non-empty string enum"
            );
            if let Some(values) = exact_values {
                property.remove("enum");
                property.insert("enumCaseInsensitive".to_string(), values);
                promoted += 1;
            }
        }
    }
    Ok(promoted)
}

/// Removes `dependentExcluded` trigger properties that a dedicated engine rule
/// already enforces, so the schema validator's generic mutually-exclusive check
/// does not duplicate the rule's finding. Returns the number of trigger entries
/// removed. An already-absent trigger is a valid no-op because the owning
/// extension may be excluded from compiled schemas entirely.
fn strip_superseded_dependent_excluded(
    raw_schemas: &mut HashMap<String, serde_json::Value>,
    handwritten_dir: &Path,
    pruning_report: &mut SyncPruningReport,
) -> anyhow::Result<usize> {
    #[derive(Deserialize)]
    struct Overrides {
        remove_dependent_excluded: BTreeMap<String, Vec<String>>,
    }
    let path = handwritten_dir.join("schema_dependent_excluded_overrides.json");
    let contents =
        fs::read_to_string(&path).map_err(|source| anyhow::anyhow!("failed to read {}: {}", path.display(), source))?;
    let parsed: Overrides = serde_json::from_str(&contents)
        .map_err(|source| anyhow::anyhow!("failed to parse {}: {}", path.display(), source))?;
    anyhow::ensure!(
        !parsed.remove_dependent_excluded.is_empty(),
        "{}: remove_dependent_excluded must not be empty",
        path.display()
    );

    let mut removed = 0;
    for (type_name, triggers) in &parsed.remove_dependent_excluded {
        anyhow::ensure!(
            !triggers.is_empty() && triggers.iter().all(|trigger| !trigger.trim().is_empty()),
            "{}: dependentExcluded override for '{}' must contain nonblank triggers",
            path.display(),
            type_name
        );
        let Some(schema) = raw_schemas.get_mut(type_name) else {
            for trigger in triggers {
                pruning_report.record(PrunedMapping {
                    source: DEPENDENT_EXCLUDED_OVERRIDE_SOURCE.to_string(),
                    resource_type: type_name.clone(),
                    mapping: trigger.clone(),
                    reason: ABSENT_RESOURCE_TYPE_REASON.to_string(),
                });
            }
            continue;
        };
        for trigger in triggers {
            removed += remove_dependent_excluded_trigger(schema, trigger);
        }
    }
    Ok(removed)
}

/// Recursively removes `dependentExcluded.<trigger>` wherever it appears in a
/// schema value, returning the count removed.
fn remove_dependent_excluded_trigger(value: &mut serde_json::Value, trigger: &str) -> usize {
    let mut removed = 0;
    match value {
        serde_json::Value::Object(map) => {
            if let Some(de) = map.get_mut("dependentExcluded").and_then(|v| v.as_object_mut())
                && de.remove(trigger).is_some()
            {
                removed += 1;
            }
            for v in map.values_mut() {
                removed += remove_dependent_excluded_trigger(v, trigger);
            }
        }
        serde_json::Value::Array(arr) => {
            for v in arr.iter_mut() {
                removed += remove_dependent_excluded_trigger(v, trigger);
            }
        }
        _ => {}
    }
    removed
}

/// Reads the raw GetAtt additions synced into `upstream_dir`. These extend the
/// schema-derived readOnly attributes with the full set CloudFormation exposes
/// for Fn::GetAtt on each resource type.
fn read_getatt_additions(upstream_dir: &Path) -> anyhow::Result<(BTreeMap<String, Vec<String>>, Vec<PrunedMapping>)> {
    #[derive(Deserialize)]
    struct GetAttAdditions {
        getatt_additions: BTreeMap<String, Vec<String>>,
        #[serde(default)]
        pruned_mappings: Vec<PrunedMapping>,
    }
    let path = upstream_dir.join(format!("{GETATT_ADDITIONS_NAME}.json"));
    let contents =
        fs::read_to_string(&path).map_err(|source| anyhow::anyhow!("failed to read {}: {}", path.display(), source))?;
    let parsed: GetAttAdditions = serde_json::from_str(&contents)
        .map_err(|source| anyhow::anyhow!("failed to parse {}: {}", path.display(), source))?;
    anyhow::ensure!(!parsed.getatt_additions.is_empty(), "{}: getatt_additions must not be empty", path.display());
    Ok((parsed.getatt_additions, parsed.pruned_mappings))
}

/// Reads overrides for the type CloudFormation returns from `Fn::GetAtt` on
/// specific attributes, where it differs from the raw schema property type
/// (CloudFormation stringifies many GetAtt return values).
fn read_getatt_return_type_overrides(
    handwritten_dir: &Path,
) -> anyhow::Result<BTreeMap<String, BTreeMap<String, String>>> {
    #[derive(Deserialize)]
    struct Overrides {
        getatt_return_type_overrides: BTreeMap<String, BTreeMap<String, String>>,
    }
    let path = handwritten_dir.join("getatt_return_type_overrides.json");
    let contents =
        fs::read_to_string(&path).map_err(|source| anyhow::anyhow!("failed to read {}: {}", path.display(), source))?;
    let parsed: Overrides = serde_json::from_str(&contents)
        .map_err(|source| anyhow::anyhow!("failed to parse {}: {}", path.display(), source))?;
    anyhow::ensure!(
        !parsed.getatt_return_type_overrides.is_empty(),
        "{}: getatt_return_type_overrides must not be empty",
        path.display()
    );
    Ok(parsed.getatt_return_type_overrides)
}

/// Generates user-settable primary identifier properties per resource type,
/// excluding service-generated (readOnly) identifiers.
fn generate_primary_identifiers(raw: &HashMap<String, serde_json::Value>) -> String {
    let mut ids: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (tn, schema) in raw {
        let primary = match schema.get("primaryIdentifier").and_then(|v| v.as_array()) {
            Some(arr) => arr,
            None => continue,
        };
        let read_only: HashSet<&str> = schema
            .get("readOnlyProperties")
            .and_then(|v| v.as_array())
            .map(|arr| arr.iter().filter_map(|v| v.as_str()).collect())
            .unwrap_or_default();
        // Skip if any primary ID is read-only (service-generated)
        if primary.iter().any(|p| p.as_str().map(|s| read_only.contains(s)).unwrap_or(false)) {
            continue;
        }
        let props: Vec<String> = primary
            .iter()
            .filter_map(|p| {
                let s = p.as_str()?;
                let name = s.strip_prefix("/properties/")?;
                // Skip nested paths - only root-level properties
                if name.contains('/') {
                    return None;
                }
                Some(name.to_string())
            })
            .collect();
        if props.is_empty() || props.len() != primary.len() {
            continue;
        }
        ids.insert(tn.clone(), props);
    }
    // Types whose schema identifier is service-generated but whose customer-set
    // name must still be unique; the runtime derivation applies the same table.
    for (type_name, id_props) in PRIMARY_IDENTIFIER_OVERRIDES {
        ids.insert((*type_name).to_string(), id_props.iter().map(|s| s.to_string()).collect());
    }
    serde_json::to_string_pretty(&serde_json::json!({"primary_identifiers": ids})).unwrap()
}

/// Extracts lifecycle metadata (shutdown/sunset/maintenance) from patched schemas.
fn generate_resource_lifecycle(raw_schemas: &HashMap<String, serde_json::Value>) -> String {
    let mut lifecycle_map: BTreeMap<String, serde_json::Value> = BTreeMap::new();
    for (type_name, schema) in raw_schemas {
        if let Some(lc) = schema.get("lifecycle").and_then(|v| v.as_object())
            && let Some(status) = lc.get("status").and_then(|s| s.as_str())
        {
            let mut entry = serde_json::json!({"status": status});
            if let Some(date) = lc.get("date").and_then(|d| d.as_str()) {
                entry["date"] = serde_json::Value::String(date.to_string());
            }
            lifecycle_map.insert(type_name.clone(), entry);
        }
    }
    serde_json::to_string_pretty(&serde_json::json!({"resource_lifecycle": lifecycle_map})).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compiled_schema::{RefSiblings, compile_schema_with};
    use serde_json::json;

    #[test]
    fn extension_definitions_are_hoisted_and_conflicts_fail_closed() {
        let mut resource = json!({
            "definitions": { "Existing": { "type": "string" } },
            "properties": {}
        });
        let mut fragment = json!({
            "definitions": {
                "Existing": { "type": "string" },
                "Added": { "type": "integer" }
            },
            "properties": { "Value": { "$ref": "#/definitions/Added" } }
        });

        hoist_extension_definitions(&mut resource, &mut fragment, "AWS::Test::Resource").unwrap();

        assert_eq!(resource["definitions"]["Added"]["type"], "integer");
        assert!(fragment.get("definitions").is_none());
        assert_eq!(fragment["properties"]["Value"]["$ref"], "#/definitions/Added");

        let mut conflicting = json!({ "definitions": { "Existing": { "type": "number" } } });
        let error = hoist_extension_definitions(&mut resource, &mut conflicting, "AWS::Test::Resource").unwrap_err();
        assert!(error.to_string().contains("Existing"));
    }

    #[test]
    fn extension_target_follows_refs_and_array_items() {
        let mut resource = json!({
            "properties": {
                "Containers": { "type": "array", "items": { "$ref": "#/definitions/Container" } }
            },
            "definitions": {
                "Container": {
                    "type": "object",
                    "properties": { "Logging": { "$ref": "#/definitions/Logging" } }
                },
                "Logging": { "type": "object", "properties": { "Driver": { "type": "string" } } }
            }
        });
        let mut entry = ExtensionManifestEntry {
            resource_type: "AWS::Test::Resource".to_string(),
            target_path: vec!["Containers".to_string(), "*".to_string(), "Logging".to_string()],
            rule_id: "E3046".to_string(),
            all_matches: true,
            schema: json!({ "if": { "required": ["Driver"] }, "then": { "required": ["Options"] } }),
        };

        let target_pointer = match extension_target_pointer(&resource, &entry.target_path).unwrap() {
            ExtensionTarget::Present(pointer) => pointer,
            ExtensionTarget::Absent => panic!("fixture target should exist"),
        };
        apply_extension_fragment(&mut resource, &mut entry, &target_pointer).unwrap();

        let fragment = &resource["definitions"]["Logging"]["allOf"][0];
        assert_eq!(fragment[keywords::DIAGNOSTIC_RULE]["ruleId"], "E3046");
        assert_eq!(fragment[keywords::DIAGNOSTIC_RULE]["allMatches"], true);
    }

    #[test]
    fn removed_extension_resource_type_is_pruned_with_reason() {
        let mut schemas = HashMap::new();
        let mut manifest = ExtensionManifest {
            extensions: vec![ExtensionManifestEntry {
                resource_type: "AWS::Removed::Resource".to_string(),
                target_path: Vec::new(),
                rule_id: "E3615".to_string(),
                all_matches: false,
                schema: json!({"type": "object"}),
            }],
        };
        let mut pruning_report = SyncPruningReport::default();

        let applied = apply_targeted_extensions(&mut schemas, &mut manifest, &mut pruning_report)
            .expect("a removed resource type should be pruned");

        assert_eq!(applied, 0);
        assert_eq!(pruning_report.pruned_mappings.len(), 1);
        assert_eq!(pruning_report.pruned_mappings[0].source, "extension_manifest");
        assert_eq!(pruning_report.pruned_mappings[0].resource_type, "AWS::Removed::Resource");
        assert_eq!(pruning_report.pruned_mappings[0].reason, "resource type is absent from downloaded schemas");
    }

    #[test]
    fn removed_extension_target_is_pruned_with_reason() {
        let mut schemas = HashMap::from([(
            "AWS::Test::Resource".to_string(),
            json!({"typeName": "AWS::Test::Resource", "properties": {}}),
        )]);
        let mut manifest = ExtensionManifest {
            extensions: vec![ExtensionManifestEntry {
                resource_type: "AWS::Test::Resource".to_string(),
                target_path: vec!["RemovedProperty".to_string()],
                rule_id: "E3615".to_string(),
                all_matches: false,
                schema: json!({"type": "object"}),
            }],
        };
        let mut pruning_report = SyncPruningReport::default();

        let applied = apply_targeted_extensions(&mut schemas, &mut manifest, &mut pruning_report)
            .expect("a removed extension target should be pruned");

        assert_eq!(applied, 0);
        assert_eq!(pruning_report.pruned_mappings.len(), 1);
        assert_eq!(pruning_report.pruned_mappings[0].source, "extension_manifest");
        assert_eq!(pruning_report.pruned_mappings[0].mapping, "E3615@RemovedProperty");
        assert_eq!(pruning_report.pruned_mappings[0].reason, "extension target is absent from downloaded schema");
    }

    #[test]
    fn malformed_extension_target_still_fails() {
        let mut schemas = HashMap::from([(
            "AWS::Test::Resource".to_string(),
            json!({
                "typeName": "AWS::Test::Resource",
                "properties": {"MalformedTarget": "not a schema object"}
            }),
        )]);
        let mut manifest = ExtensionManifest {
            extensions: vec![ExtensionManifestEntry {
                resource_type: "AWS::Test::Resource".to_string(),
                target_path: vec!["MalformedTarget".to_string()],
                rule_id: "E3615".to_string(),
                all_matches: false,
                schema: json!({"type": "object"}),
            }],
        };
        let mut pruning_report = SyncPruningReport::default();

        let error = apply_targeted_extensions(&mut schemas, &mut manifest, &mut pruning_report)
            .expect_err("a malformed extension target must fail");

        assert!(error.to_string().contains("is not a schema object"), "{error}");
        assert!(pruning_report.pruned_mappings.is_empty());
    }

    #[test]
    fn dangling_extension_reference_still_fails() {
        let mut schemas = HashMap::from([(
            "AWS::Test::Resource".to_string(),
            json!({
                "typeName": "AWS::Test::Resource",
                "properties": {"Target": {"$ref": "#/definitions/Missing"}}
            }),
        )]);
        let mut manifest = ExtensionManifest {
            extensions: vec![ExtensionManifestEntry {
                resource_type: "AWS::Test::Resource".to_string(),
                target_path: vec!["Target".to_string()],
                rule_id: "E3615".to_string(),
                all_matches: false,
                schema: json!({"type": "object"}),
            }],
        };
        let mut pruning_report = SyncPruningReport::default();

        let error = apply_targeted_extensions(&mut schemas, &mut manifest, &mut pruning_report)
            .expect_err("a dangling extension reference must fail");

        assert!(error.to_string().contains("does not exist"), "{error}");
        assert!(pruning_report.pruned_mappings.is_empty());
    }

    #[test]
    fn malformed_extension_intermediate_still_fails() {
        let mut schemas = HashMap::from([(
            "AWS::Test::Resource".to_string(),
            json!({
                "typeName": "AWS::Test::Resource",
                "properties": {"Malformed": "not a schema object"}
            }),
        )]);
        let mut manifest = ExtensionManifest {
            extensions: vec![ExtensionManifestEntry {
                resource_type: "AWS::Test::Resource".to_string(),
                target_path: vec!["Malformed".to_string(), "Child".to_string()],
                rule_id: "E3615".to_string(),
                all_matches: false,
                schema: json!({"type": "object"}),
            }],
        };
        let mut pruning_report = SyncPruningReport::default();

        let error = apply_targeted_extensions(&mut schemas, &mut manifest, &mut pruning_report)
            .expect_err("a malformed intermediate target must fail");

        assert!(error.to_string().contains("not a schema object"), "{error}");
        assert!(pruning_report.pruned_mappings.is_empty());
    }

    #[test]
    fn extension_preprocessing_promotes_only_engine_constraints() {
        let mut entry = ExtensionManifestEntry {
            resource_type: "AWS::RDS::DBInstance".to_string(),
            target_path: Vec::new(),
            rule_id: "E3691".to_string(),
            all_matches: false,
            schema: json!({

                "if": {
                    "properties": {
                        "Engine": { "const": "mysql" },
                        "EngineVersion": { "enum": ["8.0"] }
                    }
                },
                "then": {
                    "properties": {
                        "Engine": { "enum": ["mysql", "mariadb"] }
                    }
                }
            }),
        };

        preserve_extension_rule_preprocessing(&mut entry).unwrap();

        assert_eq!(entry.schema["if"]["properties"]["Engine"]["enumCaseInsensitive"], json!(["mysql"]));
        assert!(entry.schema["if"]["properties"]["Engine"].get("const").is_none());
        assert_eq!(entry.schema["then"]["properties"]["Engine"]["enumCaseInsensitive"], json!(["mysql", "mariadb"]));
        assert!(entry.schema["then"]["properties"]["Engine"].get("enum").is_none());
        assert_eq!(entry.schema["if"]["properties"]["EngineVersion"]["enum"], json!(["8.0"]));
    }

    #[test]
    fn extension_preprocessing_promotes_engine_pattern_case_insensitively() {
        let mut entry = ExtensionManifestEntry {
            resource_type: "AWS::RDS::DBInstance".to_string(),
            target_path: Vec::new(),
            rule_id: "E3682".to_string(),
            all_matches: false,
            schema: json!({
                "if": {
                    "properties": {
                        "Engine": { "pattern": "(aurora|aurora-mysql|aurora-postgresql)" }
                    }
                }
            }),
        };

        preserve_extension_rule_preprocessing(&mut entry).unwrap();

        assert_eq!(
            entry.schema["if"]["properties"]["Engine"]["pattern"],
            "(?i:(aurora|aurora-mysql|aurora-postgresql))"
        );
    }

    #[test]
    fn extension_preprocessing_normalizes_every_engine_selector_form_for_both_rules() {
        for rule_id in ["E3682", "E3691"] {
            let mut entry = ExtensionManifestEntry {
                resource_type: "AWS::RDS::DBInstance".to_string(),
                target_path: Vec::new(),
                rule_id: rule_id.to_string(),
                all_matches: false,
                schema: json!({
                    "allOf": [
                        { "properties": { "Engine": { "const": "mysql" } } },
                        { "properties": { "Engine": { "pattern": "aurora.*" } } },
                        { "properties": { "Engine": { "enumCaseInsensitive": ["postgres"] } } }
                    ]
                }),
            };

            preserve_extension_rule_preprocessing(&mut entry).unwrap();

            assert_eq!(entry.schema["allOf"][0]["properties"]["Engine"]["enumCaseInsensitive"], json!(["mysql"]));
            assert_eq!(entry.schema["allOf"][1]["properties"]["Engine"]["pattern"], "(?i:aurora.*)");
            assert_eq!(entry.schema["allOf"][2]["properties"]["Engine"]["enumCaseInsensitive"], json!(["postgres"]));
        }
    }

    #[test]
    fn extension_preprocessing_rejects_non_string_engine_pattern() {
        let mut schema = json!({ "properties": { "Engine": { "pattern": 42 } } });

        let error = promote_property_patterns_to_case_insensitive(&mut schema, "Engine").unwrap_err();
        assert!(error.to_string().contains("pattern constraint must be a string"));
    }

    #[test]
    fn extension_preprocessing_rejects_empty_engine_pattern() {
        let mut schema = json!({ "properties": { "Engine": { "pattern": "" } } });

        let error = promote_property_patterns_to_case_insensitive(&mut schema, "Engine").unwrap_err();
        assert!(error.to_string().contains("pattern constraint must not be empty"));
    }

    #[test]
    fn extension_preprocessing_rejects_missing_e3682_engine_pattern() {
        let mut entry = ExtensionManifestEntry {
            resource_type: "AWS::RDS::DBInstance".to_string(),
            target_path: Vec::new(),
            rule_id: "E3682".to_string(),
            all_matches: false,
            schema: json!({ "properties": { "EngineVersion": { "pattern": ".+" } } }),
        };

        let error = preserve_extension_rule_preprocessing(&mut entry).unwrap_err();
        assert!(error.to_string().contains("contains no Engine selector constraints"));
    }

    #[test]
    fn extension_preprocessing_rejects_missing_engine_selector() {
        let mut entry = ExtensionManifestEntry {
            resource_type: "AWS::RDS::DBInstance".to_string(),
            target_path: Vec::new(),
            rule_id: "E3691".to_string(),
            all_matches: false,
            schema: json!({ "properties": { "EngineVersion": { "enum": ["8.0"] } } }),
        };

        let error = preserve_extension_rule_preprocessing(&mut entry).unwrap_err();
        assert!(error.to_string().contains("contains no Engine selector constraints"));
    }

    #[test]
    fn extension_preprocessing_rejects_ambiguous_engine_selector() {
        let mut schema = json!({
            "properties": { "Engine": { "const": "mysql", "enum": ["mysql"] } }
        });

        let error = promote_property_constraints_to_case_insensitive(&mut schema, "Engine").unwrap_err();
        assert!(error.to_string().contains("contains both const and enum constraints"));
    }

    #[test]
    fn extension_preprocessing_rejects_invalid_engine_enum() {
        let mut schema = json!({ "properties": { "Engine": { "enum": [] } } });

        let error = promote_property_constraints_to_case_insensitive(&mut schema, "Engine").unwrap_err();
        assert!(error.to_string().contains("enum constraint must contain non-empty strings"));
    }

    #[test]
    fn extension_preprocessing_rejects_duplicate_case_insensitive_selector() {
        let mut schema = json!({
            "properties": {
                "Engine": {
                    "const": "mysql",
                    "enumCaseInsensitive": ["mysql"]
                }
            }
        });

        let error = promote_property_constraints_to_case_insensitive(&mut schema, "Engine").unwrap_err();
        assert!(error.to_string().contains("contains both exact and case-insensitive constraints"));
    }

    #[test]
    fn resolve_schema_follows_ref() {
        let mut defs = HashMap::new();
        defs.insert("MyType".to_string(), json!({"type": "string", "maxLength": 128}));
        let schema = json!({"$ref": "#/definitions/MyType"});
        let resolved = resolve_schema(&schema, Some(&defs), &mut HashSet::new());
        assert_eq!(resolved["type"], "string");
        assert_eq!(resolved["maxLength"], 128);
    }

    #[test]
    fn resolve_schema_circular_ref_terminates() {
        // A references B, B references A - must not infinite-loop
        let mut defs = HashMap::new();
        defs.insert("A".to_string(), json!({"$ref": "#/definitions/B"}));
        defs.insert("B".to_string(), json!({"$ref": "#/definitions/A"}));
        let schema = json!({"$ref": "#/definitions/A"});
        let resolved = resolve_schema(&schema, Some(&defs), &mut HashSet::new());
        // Should return the unresolved $ref for the cycle-breaking point
        assert_ne!(resolved.get("$ref"), None, "resolved schema should contain $ref");
    }

    #[test]
    fn resolve_schema_self_referencing_terminates() {
        let mut defs = HashMap::new();
        defs.insert("Self".to_string(), json!({"$ref": "#/definitions/Self"}));
        let schema = json!({"$ref": "#/definitions/Self"});
        let resolved = resolve_schema(&schema, Some(&defs), &mut HashSet::new());
        assert_ne!(resolved.get("$ref"), None, "resolved schema should contain $ref");
    }

    #[test]
    fn resolve_schema_missing_def_returns_original() {
        let schema = json!({"$ref": "#/definitions/DoesNotExist"});
        let resolved = resolve_schema(&schema, None, &mut HashSet::new());
        assert_eq!(resolved, schema);
    }

    #[test]
    fn resolve_schema_no_ref_returns_original() {
        let schema = json!({"type": "integer", "minimum": 0});
        let resolved = resolve_schema(&schema, None, &mut HashSet::new());
        assert_eq!(resolved, schema);
    }

    #[test]
    fn extract_primary_type_simple_string() {
        assert_eq!(extract_primary_type(&json!("string")), Some("string".to_string()));
    }

    #[test]
    fn extract_primary_type_array_with_null() {
        assert_eq!(extract_primary_type(&json!(["integer", "null"])), Some("integer".to_string()));
    }

    #[test]
    fn extract_primary_type_array_multiple_non_null() {
        // A union names every accepted form; the first declared member is the
        // primary type, matching the runtime `PropType::primary` resolution.
        assert_eq!(extract_primary_type(&json!(["string", "integer"])), Some("string".to_string()));
        assert_eq!(extract_primary_type(&json!(["object", "string"])), Some("object".to_string()));
        assert_eq!(extract_primary_type(&json!(["null", "object", "string"])), Some("object".to_string()));
    }

    #[test]
    fn extract_primary_type_ignores_non_string_and_null_only_members() {
        assert_eq!(extract_primary_type(&json!(["null"])), None);
        assert_eq!(extract_primary_type(&json!([1, true])), None);
        assert_eq!(extract_primary_type(&json!({"not": "a type"})), None);
    }

    #[test]
    fn extract_property_enum_prefers_enum_then_case_insensitive() {
        assert_eq!(extract_property_enum(&json!({"enum": ["a", "b"]})), Some(vec![json!("a"), json!("b")]));
        assert_eq!(
            extract_property_enum(&json!({"enumCaseInsensitive": ["container", "multinode"]})),
            Some(vec![json!("container"), json!("multinode")])
        );
        assert_eq!(
            extract_property_enum(&json!({"enum": [], "enumCaseInsensitive": ["x"]})),
            Some(vec![json!("x")]),
            "an empty enum list defers to the case-insensitive values"
        );
        assert_eq!(extract_property_enum(&json!({"type": "string"})), None);
    }

    #[test]
    fn uppercase_transforms_promote_shared_and_nested_enums() {
        let mut schemas = HashMap::from([(
            "AWS::CodeBuild::Project".to_string(),
            json!({
                "properties": {
                    "Artifacts": { "$ref": "#/definitions/Artifacts" },
                    "SecondaryArtifacts": {
                        "type": "array",
                        "items": { "$ref": "#/definitions/Artifacts" }
                    },
                    "Environment": { "$ref": "#/definitions/Environment" },
                    "Untransformed": { "enum": ["EXACT"] }
                },
                "definitions": {
                    "Artifacts": { "properties": { "Type": { "enum": ["NO_ARTIFACTS", "S3"] } } },
                    "Environment": {
                        "properties": {
                            "EnvironmentVariables": {
                                "type": "array",
                                "items": { "$ref": "#/definitions/EnvironmentVariable" }
                            }
                        }
                    },
                    "EnvironmentVariable": { "properties": { "Type": { "enum": ["PLAINTEXT"] } } }
                },
                "propertyTransform": {
                    "/properties/Artifacts/Type": "$uppercase(Type)",
                    "/properties/SecondaryArtifacts/*/Type": "$uppercase(Type)",
                    "/properties/Environment/EnvironmentVariables/*/Type": "$uppercase(Type)"
                }
            }),
        )]);

        let mut pruning_report = SyncPruningReport::default();
        let promoted = promote_uppercase_transformed_enums(&mut schemas, &mut pruning_report).unwrap();

        assert_eq!(promoted, 2, "the two artifact paths share one schema definition");
        assert!(pruning_report.pruned_mappings.is_empty());
        let project = &schemas["AWS::CodeBuild::Project"];
        let artifacts_type = project.pointer("/definitions/Artifacts/properties/Type").unwrap();
        let environment_type = project.pointer("/definitions/EnvironmentVariable/properties/Type").unwrap();
        assert_eq!(artifacts_type["enumCaseInsensitive"], json!(["NO_ARTIFACTS", "S3"]));
        assert!(artifacts_type.get("enum").is_none());
        assert_eq!(environment_type["enumCaseInsensitive"], json!(["PLAINTEXT"]));
        assert!(environment_type.get("enum").is_none());
        assert_eq!(project["properties"]["Untransformed"]["enum"], json!(["EXACT"]));
    }

    #[test]
    fn uppercase_transform_preserves_an_existing_case_insensitive_enum() {
        let mut schemas = HashMap::from([(
            "AWS::Test::Type".to_string(),
            json!({
                "properties": { "Mode": { "enumCaseInsensitive": ["ENABLED"] } },
                "propertyTransform": { "/properties/Mode": "$uppercase(Mode)" }
            }),
        )]);

        let mut pruning_report = SyncPruningReport::default();
        let promoted = promote_uppercase_transformed_enums(&mut schemas, &mut pruning_report).unwrap();

        assert_eq!(promoted, 0);
        assert!(pruning_report.pruned_mappings.is_empty());
        assert_eq!(schemas["AWS::Test::Type"]["properties"]["Mode"]["enumCaseInsensitive"], json!(["ENABLED"]));
    }

    #[test]
    fn uppercase_transform_accepts_property_path_without_leading_slash() {
        let mut schemas = HashMap::from([(
            "AWS::Test::Type".to_string(),
            json!({
                "properties": {"Mode": {"enum": ["ENABLED"]}},
                "propertyTransform": { "properties/Mode": "$uppercase(Mode)" }
            }),
        )]);
        let mut pruning_report = SyncPruningReport::default();

        let promoted = promote_uppercase_transformed_enums(&mut schemas, &mut pruning_report)
            .expect("provider propertyTransform paths may omit the leading slash");

        assert_eq!(promoted, 1);
        assert_eq!(schemas["AWS::Test::Type"]["properties"]["Mode"]["enumCaseInsensitive"], json!(["ENABLED"]));
        assert!(pruning_report.pruned_mappings.is_empty());
    }

    #[test]
    fn removed_uppercase_transform_property_is_pruned_with_reason() {
        let mut schemas = HashMap::from([(
            "AWS::Test::Type".to_string(),
            json!({
                "properties": {},
                "propertyTransform": { "/properties/Missing": "$uppercase(Missing)" }
            }),
        )]);
        let mut pruning_report = SyncPruningReport::default();

        let promoted = promote_uppercase_transformed_enums(&mut schemas, &mut pruning_report)
            .expect("a removed propertyTransform target should be pruned");

        assert_eq!(promoted, 0);
        assert!(schemas["AWS::Test::Type"]["propertyTransform"].get("/properties/Missing").is_none());
        assert_eq!(pruning_report.pruned_mappings.len(), 1);
        assert_eq!(pruning_report.pruned_mappings[0].source, "property_transform");
        assert_eq!(pruning_report.pruned_mappings[0].mapping, "/properties/Missing");
        assert_eq!(pruning_report.pruned_mappings[0].reason, "property path is absent from downloaded schema");
    }

    #[test]
    fn dangling_property_transform_reference_still_fails() {
        let mut schemas = HashMap::from([(
            "AWS::Test::Type".to_string(),
            json!({
                "properties": {"Config": {"$ref": "#/definitions/Missing"}},
                "propertyTransform": { "/properties/Config/Mode": "$uppercase(Mode)" }
            }),
        )]);
        let mut pruning_report = SyncPruningReport::default();

        let error = promote_uppercase_transformed_enums(&mut schemas, &mut pruning_report)
            .expect_err("a dangling propertyTransform reference must fail");

        assert!(error.to_string().contains("does not exist"), "{error}");
        assert!(pruning_report.pruned_mappings.is_empty());
    }

    #[test]
    fn malformed_property_transform_intermediate_still_fails() {
        let mut schemas = HashMap::from([(
            "AWS::Test::Type".to_string(),
            json!({
                "properties": {"Config": "not a schema object"},
                "propertyTransform": { "/properties/Config/Mode": "$uppercase(Mode)" }
            }),
        )]);
        let mut pruning_report = SyncPruningReport::default();

        let error = promote_uppercase_transformed_enums(&mut schemas, &mut pruning_report)
            .expect_err("a malformed propertyTransform intermediate must fail");

        assert!(error.to_string().contains("not a schema object"), "{error}");
        assert!(pruning_report.pruned_mappings.is_empty());
    }

    #[test]
    fn malformed_property_transform_still_fails() {
        let mut schemas = HashMap::from([(
            "AWS::Test::Type".to_string(),
            json!({
                "properties": {"Mode": {"enum": ["ENABLED"]}},
                "propertyTransform": { "/properties/Mode": 42 }
            }),
        )]);
        let mut pruning_report = SyncPruningReport::default();

        let error = promote_uppercase_transformed_enums(&mut schemas, &mut pruning_report)
            .expect_err("a non-string propertyTransform expression must fail");

        assert!(error.to_string().contains("propertyTransform expression must be a string"), "{error}");
        assert!(pruning_report.pruned_mappings.is_empty());
    }

    #[test]
    fn canonical_number_turns_whole_floats_into_integers_only() {
        assert_eq!(canonical_number(&json!(1.0)), json!(1));
        assert_eq!(canonical_number(&json!(-100.0)), json!(-100));
        assert_eq!(canonical_number(&json!(0.001)), json!(0.001));
        assert_eq!(canonical_number(&json!(99.999)), json!(99.999));
        assert_eq!(canonical_number(&json!(7)), json!(7));
        assert_eq!(canonical_number(&json!(9223372036854775807i64)), json!(9223372036854775807i64));
        assert_eq!(canonical_number(&json!("1.0")), json!("1.0"), "a non-number is left untouched");
    }

    #[test]
    fn build_property_schema_obj_describes_top_level_properties_only() {
        // A nested object property records its own type and constraints; the
        // shape of its sub-properties is the schema validator's concern and is
        // not repeated in the metadata.
        let mut properties = HashMap::new();
        properties.insert(
            "Config".to_string(),
            json!({
                "type": "object",
                "properties": {
                    "Name": {"type": "string", "maxLength": 64},
                    "Inner": {
                        "type": "object",
                        "properties": {
                            "Deep": {"type": "integer", "minimum": 0}
                        },
                        "required": ["Deep"]
                    }
                },
                "required": ["Name"],
                "dependentRequired": {"Name": ["Inner"]}
            }),
        );
        properties.insert(
            "Items".to_string(),
            json!({
                "type": "array",
                "minItems": 1,
                "uniqueItems": true,
                "items": {"type": "object", "properties": {"Key": {"type": "string"}}, "required": ["Key"]}
            }),
        );
        let required = vec!["Config".to_string()];
        let result = build_property_schema_obj(Some(&properties), Some(&required), None, None);

        assert_eq!(result["properties"], json!(["Config", "Items"]));
        assert_eq!(result["required"], json!(["Config"]));
        assert_eq!(result["property_types"], json!({"Config": "object", "Items": "array"}));
        assert_eq!(result["property_enums"], json!({}));
        assert_eq!(
            result["property_constraints"],
            json!({"Items": {"minItems": 1, "uniqueItems": true}}),
            "only the properties' own scalar constraints are recorded"
        );
        assert_eq!(result.get("dependent_required"), None, "a nested dependency group is not lifted to the resource");
    }

    #[test]
    fn build_property_schema_obj_records_union_types_case_insensitive_enums_and_canonical_bounds() {
        let mut properties = HashMap::new();
        properties.insert("PolicyDocument".to_string(), json!({"type": ["object", "string"]}));
        properties
            .insert("Kind".to_string(), json!({"type": "string", "enumCaseInsensitive": ["container", "multinode"]}));
        properties.insert("Order".to_string(), json!({"type": "number", "minimum": 1.0, "maximum": 1000.0}));
        properties.insert("Ratio".to_string(), json!({"type": "number", "minimum": 0.001}));
        let result = build_property_schema_obj(Some(&properties), None, None, None);

        assert_eq!(result["property_types"]["PolicyDocument"], json!("object"));
        assert_eq!(result["property_enums"]["Kind"], json!(["container", "multinode"]));
        assert_eq!(result["property_constraints"]["Order"], json!({"minimum": 1, "maximum": 1000}));
        assert_eq!(result["property_constraints"]["Ratio"], json!({"minimum": 0.001}));
    }

    #[test]
    fn build_property_schema_obj_resolves_refs_for_type_enum_and_constraints() {
        let mut defs = HashMap::new();
        defs.insert("Name".to_string(), json!({"type": "string", "pattern": "^[a-z]+$", "enum": ["alpha", "beta"]}));
        let mut properties = HashMap::new();
        properties.insert("Root".to_string(), json!({"$ref": "#/definitions/Name"}));
        let result = build_property_schema_obj(Some(&properties), None, Some(&defs), None);

        assert_eq!(result["property_types"]["Root"], json!("string"));
        assert_eq!(result["property_enums"]["Root"], json!(["alpha", "beta"]));
        assert_eq!(result["property_constraints"]["Root"], json!({"pattern": "^[a-z]+$"}));
    }

    #[test]
    fn build_property_schema_obj_circular_ref_terminates() {
        // Simulate a self-referencing definition (like AWS::Lex::Bot's recursive types)
        let mut defs = HashMap::new();
        defs.insert(
            "TreeNode".to_string(),
            json!({
                "type": "object",
                "properties": {
                    "Value": {"type": "string"},
                    "Children": {
                        "type": "array",
                        "items": {"$ref": "#/definitions/TreeNode"}
                    }
                }
            }),
        );
        let mut properties = HashMap::new();
        properties.insert("Root".to_string(), json!({"$ref": "#/definitions/TreeNode"}));
        // Must terminate without stack overflow
        let result = build_property_schema_obj(Some(&properties), None, Some(&defs), None);
        assert!(result["properties"].as_array().unwrap().contains(&json!("Root")));
        assert_eq!(result["property_types"]["Root"], json!("object"));
    }

    fn schema_top(raw: &serde_json::Value) -> SchemaTop {
        serde_json::from_value(raw.clone()).expect("schema parses")
    }

    #[test]
    fn resolve_attribute_path_type_follows_refs_at_every_hop() {
        let raw = json!({
            "typeName": "AWS::Test::Paths",
            "properties": {
                "Endpoint": {"$ref": "#/definitions/Endpoint"},
                "Inline": {"type": "object", "properties": {"Port": {"type": "integer"}}}
            },
            "definitions": {
                "Endpoint": {
                    "type": "object",
                    "properties": {"Address": {"$ref": "#/definitions/Address"}, "Zone": {"type": ["string", "null"]}}
                },
                "Address": {"type": "string"}
            }
        });
        let s = schema_top(&raw);
        let (props, defs) = (s.properties.as_ref(), s.definitions.as_ref());
        assert_eq!(resolve_attribute_path_type(props, defs, "Endpoint.Address"), Some("string".to_string()));
        assert_eq!(resolve_attribute_path_type(props, defs, "Endpoint.Zone"), Some("string".to_string()));
        assert_eq!(resolve_attribute_path_type(props, defs, "Inline.Port"), Some("integer".to_string()));
        assert_eq!(resolve_attribute_path_type(props, defs, "Endpoint"), Some("object".to_string()));
        assert_eq!(resolve_attribute_path_type(props, defs, "Endpoint.Missing"), None);
        assert_eq!(resolve_attribute_path_type(props, defs, "Inline.Port.Deeper"), None);
        assert_eq!(resolve_attribute_path_type(None, defs, "Endpoint"), None);
    }

    #[test]
    fn getatt_additions_include_extractor_pruning_records() {
        let upstream_dir = unique_tempdir("getatt_pruning_records");
        fs::write(
            upstream_dir.join(format!("{GETATT_ADDITIONS_NAME}.json")),
            serde_json::to_vec_pretty(&json!({
                "getatt_additions": {"AWS::Test::Resource": ["Arn"]},
                "pruned_mappings": [{
                    "source": "getatt_rules",
                    "resource_type": "AWS::Removed::Resource",
                    "mapping": "exceptions",
                    "reason": "resource type is absent from downloaded schemas"
                }]
            }))
            .unwrap(),
        )
        .unwrap();

        let (additions, pruned_mappings) = read_getatt_additions(&upstream_dir).unwrap();

        assert_eq!(additions["AWS::Test::Resource"], vec!["Arn"]);
        assert_eq!(pruned_mappings.len(), 1);
        assert_eq!(pruned_mappings[0].source, "getatt_rules");
        assert_eq!(pruned_mappings[0].resource_type, "AWS::Removed::Resource");
        fs::remove_dir_all(upstream_dir).unwrap();
    }

    #[test]
    fn getatt_types_resolve_refs_unions_nested_paths_and_apply_overrides() {
        let raw = json!({
            "typeName": "AWS::Test::GetAtt",
            "properties": {
                // The definition is authoritative; the sibling `type` beside the
                // `$ref` is ignored, as the compiled schemas ignore it.
                "Mode": {"$ref": "#/definitions/Mode", "type": "object"},
                "Endpoint": {"$ref": "#/definitions/Endpoint"},
                "Document": {"type": ["object", "string"]},
                "Port": {"type": "integer"},
                "Untyped": {"$ref": "#/definitions/Missing"}
            },
            "definitions": {
                "Mode": {"type": "string", "enum": ["a", "b"]},
                "Endpoint": {"type": "object", "properties": {"Address": {"type": "string"}, "Port": {"type": "integer"}}}
            },
            "readOnlyProperties": ["/properties/Endpoint", "/properties/Endpoint/Address", "/properties/Endpoint/Port"]
        });
        let mut schemas = HashMap::new();
        schemas.insert("AWS::Test::GetAtt".to_string(), (String::new(), schema_top(&raw)));
        let additions = BTreeMap::from([("AWS::Test::GetAtt".to_string(), vec!["Mode".to_string()])]);
        let overrides = BTreeMap::from([(
            "AWS::Test::GetAtt".to_string(),
            BTreeMap::from([("Endpoint.Port".to_string(), "string".to_string())]),
        )]);

        let out: serde_json::Value =
            serde_json::from_str(&generate_getatt_data(&schemas, &additions, &overrides)).expect("valid JSON");

        assert_eq!(
            out["getatt_attributes"]["AWS::Test::GetAtt"],
            json!(["Endpoint", "Endpoint.Address", "Endpoint.Port", "Mode"]),
            "readOnly paths plus the additions, sorted"
        );
        assert_eq!(
            out["getatt_attribute_types"]["AWS::Test::GetAtt"],
            json!({
                "Mode": "string",
                "Endpoint": "object",
                "Endpoint.Address": "string",
                "Endpoint.Port": "string",
                "Document": "object",
                "Port": "integer"
            }),
            "every typed top-level property and nested readOnly path, with the override applied"
        );
    }

    #[test]
    fn dependent_exclusion_overrides_are_idempotent_and_prune_removed_resource_types() {
        let directory = unique_tempdir("dependent_exclusion_overrides");
        fs::write(
            directory.join("schema_dependent_excluded_overrides.json"),
            r#"{"remove_dependent_excluded":{"AWS::Test::Resource":["Mode"]}}"#,
        )
        .unwrap();
        let schema = json!({"dependentExcluded":{"Mode":["Other"]}});
        let mut schemas = HashMap::from([("AWS::Test::Resource".to_string(), schema)]);
        let mut pruning_report = SyncPruningReport::default();

        assert_eq!(strip_superseded_dependent_excluded(&mut schemas, &directory, &mut pruning_report).unwrap(), 1);
        assert!(schemas["AWS::Test::Resource"]["dependentExcluded"].get("Mode").is_none());
        assert!(pruning_report.pruned_mappings.is_empty());

        assert_eq!(strip_superseded_dependent_excluded(&mut schemas, &directory, &mut pruning_report).unwrap(), 0);
        assert!(pruning_report.pruned_mappings.is_empty());

        fs::write(
            directory.join("schema_dependent_excluded_overrides.json"),
            r#"{"remove_dependent_excluded":{"AWS::Test::Missing":["Mode"]}}"#,
        )
        .unwrap();
        assert_eq!(strip_superseded_dependent_excluded(&mut schemas, &directory, &mut pruning_report).unwrap(), 0);
        assert_eq!(pruning_report.pruned_mappings.len(), 1);
        assert_eq!(pruning_report.pruned_mappings[0].source, "dependent_excluded_override");
        assert_eq!(pruning_report.pruned_mappings[0].resource_type, "AWS::Test::Missing");
        assert_eq!(pruning_report.pruned_mappings[0].mapping, "Mode");
        assert_eq!(pruning_report.pruned_mappings[0].reason, "resource type is absent from downloaded schemas");
    }

    /// End-to-end process fixture containing every required upstream input.
    /// The fixture is built in the test rather than depending on the developer's
    /// ignored `upstream/` cache, so clean and partially-synced workspaces exercise
    /// the same maintenance path.
    #[test]
    fn process_schemas_with_complete_fixture() {
        let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
        let output_dir = unique_tempdir("process_output");
        let upstream_dir = unique_tempdir("process_upstream");
        let schemas_dir = upstream_dir.join("schemas");
        let extensions_dir = upstream_dir.join("extensions");
        fs::create_dir_all(&schemas_dir).unwrap();
        fs::create_dir_all(&extensions_dir).unwrap();
        fs::write(
            schemas_dir.join("aws-cloudwatch-alarm.json"),
            serde_json::to_vec_pretty(&json!({
                "typeName": "AWS::CloudWatch::Alarm",
                "properties": {
                    "Period": { "type": "integer", "minimum": 1 },
                    "AlarmArn": { "type": "string" }
                },
                "required": ["Period"],
                "readOnlyProperties": ["/properties/AlarmArn"],
                "primaryIdentifier": ["/properties/AlarmArn"]
            }))
            .unwrap(),
        )
        .unwrap();
        let lambda = "AWS::Lambda::Function";
        let mut updated = json!({"typeName":lambda, "properties":{"PackageType":{"type":"string"}}});
        let previous = compile_schema_with(lambda, &updated, RefSiblings::Ignore);
        let baseline = upstream_dir.join("previous_compiled.json");
        fs::write(&baseline, serde_json::to_vec(&json!({(lambda):previous})).unwrap()).unwrap();
        updated["properties"]["Runtime"] = json!({"$ref":"#/definitions/Runtime"});
        updated["definitions"] = json!({"Runtime":{"type":"string"}});
        updated["allOf"] = json!([{"if":{"futurePredicate":true}, "then":{"required":["Runtime"]}}]);
        fs::write(schemas_dir.join("aws-lambda-function.json"), serde_json::to_vec(&updated).unwrap()).unwrap();
        let new_type = "AWS::Test::Future";
        let future = json!({"typeName":new_type, "properties":{"Mode":{"type":"string"}}, "oneOf":[
            {"if":{"futurePredicate":true},"then":{"required":["Mode"]}}, {"properties":{"Mode":false}}
        ]});
        fs::write(schemas_dir.join("aws-test-future.json"), serde_json::to_vec(&future).unwrap()).unwrap();
        let patched_dir = output_dir.join("patched_schemas");
        fs::create_dir_all(&patched_dir).unwrap();
        fs::write(patched_dir.join("aws-test-future.json"), serde_json::to_vec(&future).unwrap()).unwrap();
        fs::write(
            extensions_dir.join(EXTENSION_MANIFEST_FILE),
            serde_json::to_vec_pretty(&json!({
                "extensions": [{
                    "resourceType": "AWS::CloudWatch::Alarm",
                    "targetPath": [],
                    "ruleId": "E3615",
                    "allMatches": false,
                    "schema": {
                        "if": { "required": ["Period"] },
                        "then": { "properties": { "Period": { "minimum": 1 } } }
                    }
                }]
            }))
            .unwrap(),
        )
        .unwrap();
        fs::write(
            upstream_dir.join(format!("{GETATT_ADDITIONS_NAME}.json")),
            serde_json::to_vec_pretty(&json!({
                "getatt_additions": { "AWS::CloudWatch::Alarm": ["AlarmArn"], (new_type): ["Mode"] }
            }))
            .unwrap(),
        )
        .unwrap();
        let data_dir = output_dir.join("data");
        fs::create_dir_all(&data_dir).unwrap();
        fs::write(
            data_dir.join("region_resource_types.json"),
            serde_json::to_vec_pretty(&json!({
                "region_resource_types": {
                    "us-east-1": {
                        "AWS::CloudWatch::Alarm": true,
                        "AWS::Lambda::Function": true
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();

        let stats = process_with_baseline(&upstream_dir, &output_dir, &manifest.join("handwritten"), &baseline)
            .expect("complete process fixture should succeed");
        assert!(stats.files_written > 0);
        for output in [
            "schema_metadata.json",
            "getatt_attributes.json",
            "known_resource_types.json",
            "primary_identifiers.json",
            "sync_pruning_report.json",
        ] {
            assert!(data_dir.join(output).is_file(), "missing generated {output}");
        }

        let pruning_report: serde_json::Value =
            serde_json::from_slice(&fs::read(data_dir.join("sync_pruning_report.json")).unwrap()).unwrap();
        let pruned = pruning_report["pruned_mappings"].as_array().unwrap();
        assert_eq!(pruned.len(), 2);
        assert_eq!(pruned[0]["resource_type"], lambda);
        assert!(pruned[0]["reason"].as_str().unwrap().contains("allOf[0].if"));
        assert_eq!(pruned[1]["resource_type"], new_type);
        assert!(pruned[1]["reason"].as_str().unwrap().contains("deferred new compiled resource schema"));

        let metadata: serde_json::Value =
            serde_json::from_slice(&fs::read(data_dir.join("schema_metadata.json")).unwrap()).unwrap();
        let alarm = &metadata["schema_metadata"]["AWS::CloudWatch::Alarm"];
        assert_eq!(alarm["properties"], json!(["AlarmArn", "Period"]));
        assert_eq!(metadata["schema_metadata"][lambda]["properties"], json!(["PackageType", "Runtime"]));
        assert!(metadata["schema_metadata"].get(new_type).is_none());
        assert!(!patched_dir.join("aws-test-future.json").exists());
        let lambda_schema: serde_json::Value =
            serde_json::from_slice(&fs::read(patched_dir.join("aws-lambda-function.json")).unwrap()).unwrap();
        assert!(lambda_schema.get("allOf").is_none());
        let names: serde_json::Value =
            serde_json::from_slice(&fs::read(data_dir.join("known_resource_types.json")).unwrap()).unwrap();
        assert!(names["known_resource_types"].as_array().unwrap().contains(&json!(new_type)));
        let attributes: serde_json::Value =
            serde_json::from_slice(&fs::read(data_dir.join("getatt_attributes.json")).unwrap()).unwrap();
        assert!(attributes["getatt_attributes"].get(new_type).is_none());
        let patched: serde_json::Value =
            serde_json::from_slice(&fs::read(output_dir.join("patched_schemas/aws-cloudwatch-alarm.json")).unwrap())
                .unwrap();
        assert_eq!(patched["allOf"][0][keywords::DIAGNOSTIC_RULE]["ruleId"], "E3615");

        fs::remove_dir_all(output_dir).unwrap();
        fs::remove_dir_all(upstream_dir).unwrap();
    }

    fn unique_tempdir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("data_source_test_{}_{}", std::process::id(), name));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn region_resource_types_union_errors_when_file_absent() {
        let directory = unique_tempdir("region_types_missing");

        let error = read_region_resource_types_union(&directory)
            .expect_err("missing required region_resource_types.json must fail");

        assert!(
            error.to_string().contains("failed to read required"),
            "error must identify the missing required file: {error}"
        );
    }

    #[test]
    fn region_resource_types_union_collects_types_across_regions() {
        let dir = unique_tempdir("region_types_union");
        let region_file = json!({
            "region_resource_types": {
                "us-east-1": {
                    "AWS::S3::Bucket": true,
                    "AWS::CDK::Metadata": true,
                },
                "cn-north-1": {
                    "AWS::S3::Bucket": true,
                    "AWS::CDK::Metadata": true,
                    "AWS::Special::ChinaOnlyType": true,
                },
            }
        });
        fs::write(dir.join("region_resource_types.json"), serde_json::to_string(&region_file).unwrap()).unwrap();

        let union = read_region_resource_types_union(&dir).expect("should parse valid file");

        assert_eq!(
            union,
            ["AWS::CDK::Metadata", "AWS::S3::Bucket", "AWS::Special::ChinaOnlyType"]
                .into_iter()
                .map(String::from)
                .collect::<BTreeSet<String>>(),
            "union should contain every type from every region exactly once"
        );
    }

    #[test]
    fn region_resource_types_union_errors_when_top_level_key_missing() {
        let dir = unique_tempdir("region_types_malformed");
        fs::write(dir.join("region_resource_types.json"), r#"{"wrong_key": {}}"#).unwrap();

        let result = read_region_resource_types_union(&dir);

        let err_msg = result.expect_err("should fail when top-level key is missing").to_string();
        assert!(
            err_msg.contains("missing 'region_resource_types' object"),
            "error must surface the missing top-level key, got: {}",
            err_msg
        );
    }

    #[test]
    fn region_resource_types_union_errors_on_invalid_json() {
        let dir = unique_tempdir("region_types_invalid_json");
        fs::write(dir.join("region_resource_types.json"), "not json at all {{{").unwrap();

        let result = read_region_resource_types_union(&dir);

        assert!(result.is_err(), "should fail on malformed JSON instead of silently returning empty");
    }
}

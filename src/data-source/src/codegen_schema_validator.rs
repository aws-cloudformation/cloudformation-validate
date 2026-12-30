use crate::extensions::{EXTENSION_MANIFEST_FILE, read_schema_extensions};
use crate::schema_compiler::{
    CompiledSchema, RefSiblings, audit_conditionals, audit_resource_schema, compile_schema_with, keywords,
    unsupported_root_conditionals,
};
use anyhow::Context;
use log::info;
use serde_json::Value;
use std::collections::BTreeMap;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

#[derive(Debug)]
pub struct UnsupportedConditionals(Vec<String>);

impl std::fmt::Display for UnsupportedConditionals {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "schema constraints the compiler cannot represent:\n  {}", self.0.join("\n  "))
    }
}

impl std::error::Error for UnsupportedConditionals {}

/// Generate compiled schemas from data-source/generated/ into generated/schema-validator/.
pub fn generate(generated_dir: &Path, upstream_dir: &Path) -> anyhow::Result<()> {
    generate_with_handwritten(generated_dir, upstream_dir, &Path::new(env!("CARGO_MANIFEST_DIR")).join("handwritten"))
}

pub(crate) fn generate_with_handwritten(
    generated_dir: &Path,
    upstream_dir: &Path,
    handwritten_dir: &Path,
) -> anyhow::Result<()> {
    let schema_dir = generated_dir.join("patched_schemas");
    let output_dir = generated_dir.join("schema-validator");

    anyhow::ensure!(
        schema_dir.exists(),
        "Patched schema directory not found: {}\nRun data-source generate first.",
        schema_dir.display()
    );
    fs::create_dir_all(&output_dir)?;

    let mut raw: BTreeMap<String, serde_json::Value> = BTreeMap::new();
    for entry in fs::read_dir(&schema_dir)? {
        let p = entry?.path();
        if p.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        // These are schemas this pipeline just wrote to patched_schemas/, so a
        // read/parse failure or missing typeName is corruption - fail loudly.
        let content = fs::read_to_string(&p).map_err(|e| anyhow::anyhow!("failed to read {}: {}", p.display(), e))?;
        let json: serde_json::Value =
            serde_json::from_str(&content).map_err(|e| anyhow::anyhow!("failed to parse {}: {}", p.display(), e))?;
        let Some(tn) = json.get("typeName").and_then(|v| v.as_str()) else {
            anyhow::bail!("patched schema {} has no 'typeName'", p.display());
        };
        raw.insert(tn.to_string(), json);
    }
    anyhow::ensure!(!raw.is_empty(), "no patched schemas found in {}", schema_dir.display());

    let mut compiled: BTreeMap<String, CompiledSchema> = BTreeMap::new();
    for (tn, schema) in &raw {
        let findings = unsupported_root_conditionals(tn, schema);
        if !findings.is_empty() {
            return Err(UnsupportedConditionals(findings).into());
        }
        compiled.insert(tn.clone(), compile_schema_with(tn, schema, RefSiblings::Ignore));
    }
    let json_bytes = serde_json::to_string_pretty(&compiled)?;
    fs::write(output_dir.join("compiled_schemas.json"), json_bytes.as_bytes())?;
    info!("Compiled {} schemas ({} bytes) -> compiled_schemas.json", compiled.len(), json_bytes.len());

    generate_ref_types(&raw, &output_dir)?;
    generate_region_enums(generated_dir, &output_dir)?;
    generate_extension_data(upstream_dir, &output_dir)?;
    generate_gather_extension_data(upstream_dir, &output_dir, handwritten_dir)?;

    Ok(())
}

pub(crate) fn retain_supported_schemas(
    schemas: &mut HashMap<String, Value>,
    baseline: &Path,
) -> anyhow::Result<BTreeMap<String, Vec<String>>> {
    let mut previous_schemas: Option<BTreeMap<String, Value>> = None;
    let mut deferred = BTreeMap::new();
    let mut omitted = Vec::new();
    let mut inseparable = Vec::new();
    for (tn, schema) in schemas.iter_mut() {
        let audit = audit_resource_schema(tn, schema);
        if audit.messages.is_empty() {
            continue;
        }
        anyhow::ensure!(!audit.invalid, "invalid resource schema:\n  {}", audit.messages.join("\n  "));
        if previous_schemas.is_none() {
            if !baseline.try_exists()? {
                inseparable.extend(audit.messages);
                continue;
            }
            previous_schemas = Some(
                serde_json::from_slice(&fs::read(baseline)?)
                    .with_context(|| format!("invalid compiled schema baseline {}", baseline.display()))?,
            );
        }
        let previous = previous_schemas.as_ref().and_then(|schemas| schemas.get(tn));
        match supported_root_constraints(tn, schema, previous)? {
            Some(supported) => {
                *schema = supported;
                deferred.insert(tn.clone(), audit.messages);
            }
            None if previous.is_none() => {
                omitted.push(tn.clone());
                deferred.insert(
                    tn.clone(),
                    audit
                        .messages
                        .into_iter()
                        .map(|reason| format!("deferred new compiled resource schema: {reason}"))
                        .collect(),
                );
            }
            None => inseparable.extend(audit.messages),
        }
    }
    if !inseparable.is_empty() {
        inseparable.sort();
        return Err(UnsupportedConditionals(inseparable).into());
    }
    for name in omitted {
        schemas.remove(&name);
    }
    Ok(deferred)
}

fn supported_root_constraints(type_name: &str, raw: &Value, previous: Option<&Value>) -> anyhow::Result<Option<Value>> {
    let mut supported = raw.clone();
    let members = supported.as_object_mut().context("expected a resource schema object")?;
    omit_unsupported_conditional(type_name, members, raw);
    // A whole root conjunct can be omitted independently. Changing a branch of a disjunction,
    // negation or predicate can reverse which templates the enclosing expression accepts.
    if let Some(conjuncts) = members.get_mut(keywords::ALL_OF).and_then(Value::as_array_mut) {
        conjuncts.retain_mut(|conjunct| {
            if audit_conditionals(type_name, conjunct, raw).messages.is_empty() {
                return true;
            }
            let Some(members) = conjunct.as_object_mut() else { return false };
            omit_unsupported_conditional(type_name, members, raw);
            !members.is_empty() && audit_conditionals(type_name, conjunct, raw).messages.is_empty()
        });
        if conjuncts.is_empty() {
            members.remove(keywords::ALL_OF);
        }
    }
    if !unsupported_root_conditionals(type_name, &supported).is_empty() {
        return Ok(None);
    }
    if let Some(previous) = previous {
        let mut existing = serde_json::to_value(compile_schema_with(type_name, &supported, RefSiblings::Ignore))?;
        // New named properties and definitions can ship alongside the independent new
        // conjunct. Every previously shipped constraint must still compile identically.
        for field in [keywords::PROPERTIES, keywords::DEFINITIONS] {
            if let Some(names) = existing.get_mut(field).and_then(Value::as_object_mut) {
                names.retain(|name, _| previous[field].get(name).is_some());
            }
        }
        if &existing != previous {
            return Ok(None);
        }
    }
    Ok(Some(supported))
}

fn omit_unsupported_conditional(
    type_name: &str,
    members: &mut serde_json::Map<String, Value>,
    resource_schema: &Value,
) {
    if !members.contains_key(keywords::IF) {
        return;
    }
    let keys = [keywords::IF, keywords::THEN, keywords::ELSE];
    let conditional =
        keys.into_iter().filter_map(|key| members.get(key).map(|value| (key.to_string(), value.clone()))).collect();
    if !audit_conditionals(type_name, &Value::Object(conditional), resource_schema).messages.is_empty() {
        for key in keys {
            members.remove(key);
        }
    }
}

/// Compile Ref return types (primaryIdentifier → property type resolution) and
/// the format-compatibility table into ref_types.json. GetAtt return types are
/// not repeated here: the runtime reads them from `data/getatt_attributes.json`.
fn generate_ref_types(raw_schemas: &BTreeMap<String, serde_json::Value>, output_dir: &Path) -> anyhow::Result<()> {
    let mut ref_returns: BTreeMap<String, String> = BTreeMap::new();

    for (type_name, schema) in raw_schemas {
        let primary_ids = schema.get("primaryIdentifier").and_then(|v| v.as_array()).unwrap_or(&Vec::new()).clone();
        let read_only: HashSet<String> = schema
            .get("readOnlyProperties")
            .and_then(|v| v.as_array())
            .map(|arr| arr.iter().filter_map(|v| v.as_str().map(String::from)).collect())
            .unwrap_or_default();

        if primary_ids.len() != 1
            || primary_ids.iter().any(|p| p.as_str().map(|s| read_only.contains(s)).unwrap_or(false))
        {
            if !primary_ids.is_empty() {
                ref_returns.insert(type_name.clone(), "string".into());
            }
            continue;
        }

        if let Some(path) = primary_ids[0].as_str().and_then(|s| s.strip_prefix("/properties/")) {
            let prop_type = resolve_property_type(schema, path);
            ref_returns.insert(type_name.clone(), prop_type);
        }
    }

    let format_compatible: BTreeMap<String, Vec<String>> = [
        ("AWS::EC2::VPC.Id", vec!["AWS::EC2::VPC"]),
        ("AWS::EC2::Subnet.Id", vec!["AWS::EC2::Subnet"]),
        ("AWS::EC2::SecurityGroup.Id", vec!["AWS::EC2::SecurityGroup"]),
        ("AWS::EC2::Image.Id", vec![]),
        ("AWS::EC2::KeyPair.KeyName", vec!["AWS::EC2::KeyPair"]),
        ("AWS::EC2::Volume.Id", vec!["AWS::EC2::Volume"]),
        ("AWS::EC2::NetworkInterface.Id", vec!["AWS::EC2::NetworkInterface"]),
        ("AWS::Route53::HostedZone.Id", vec!["AWS::Route53::HostedZone"]),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v.into_iter().map(String::from).collect()))
    .collect();

    let ref_types = serde_json::json!({
        "ref_returns": ref_returns,
        "format_compatible_types": format_compatible,
    });
    let bytes = serde_json::to_string_pretty(&ref_types)?;
    fs::write(output_dir.join("ref_types.json"), bytes.as_bytes())?;
    info!("Compiled ref types: {} Ref returns -> ref_types.json", ref_returns.len());
    Ok(())
}

/// Resolve a property's type from the raw schema by following JSON pointer paths and $ref chains.
fn resolve_property_type(schema: &serde_json::Value, prop_path: &str) -> String {
    let segments: Vec<&str> = prop_path.split('/').collect();
    let mut current = schema.get("properties");
    for seg in &segments {
        current = current.and_then(|v| v.get(*seg));
    }
    let Some(prop) = current else {
        return "string".into();
    };

    if let Some(ref_str) = prop.get("$ref").and_then(|v| v.as_str())
        && let Some(def_name) = ref_str.strip_prefix("#/definitions/")
        && let Some(def) = schema.get("definitions").and_then(|d| d.get(def_name))
    {
        return extract_type_string(def);
    }
    extract_type_string(prop)
}

fn extract_type_string(prop: &serde_json::Value) -> String {
    match prop.get("type") {
        Some(serde_json::Value::String(s)) => s.clone(),
        Some(serde_json::Value::Array(arr)) => {
            arr.iter().filter_map(|v| v.as_str()).find(|s| *s != "null").unwrap_or("string").to_string()
        }
        _ => "string".into(),
    }
}

/// Build region_enums.json from per-region enum data files.
fn generate_region_enums(generated_dir: &Path, output_dir: &Path) -> anyhow::Result<()> {
    let enum_file_mappings: &[(&str, &str, &str)] = &[
        ("aws_ec2_instance_instancetype_enum", "AWS::EC2::Instance", "InstanceType"),
        ("aws_emr_cluster_instancetypeconfig_instancetype_enum", "AWS::EMR::Cluster", "Instances.MasterInstanceType"),
        ("aws_gamelift_fleet_ec2instancetype_enum", "AWS::GameLift::Fleet", "EC2InstanceType"),
    ];

    let mut region_enums: BTreeMap<String, BTreeMap<String, Vec<String>>> = BTreeMap::new();
    let data_dir = generated_dir.join("data");

    for (file_key, resource_type, prop_name) in enum_file_mappings {
        let path = data_dir.join(format!("{}.json", file_key));
        let content = fs::read_to_string(&path)
            .map_err(|source| anyhow::anyhow!("failed to read required {}: {}", path.display(), source))?;
        let json: serde_json::Value = serde_json::from_str(&content)
            .map_err(|source| anyhow::anyhow!("failed to parse required {}: {}", path.display(), source))?;
        let data = json
            .get(*file_key)
            .and_then(|value| value.as_object())
            .ok_or_else(|| anyhow::anyhow!("{} is missing required '{}' object", path.display(), file_key))?;
        anyhow::ensure!(!data.is_empty(), "{}: '{}' must not be empty", path.display(), file_key);

        let map_key = format!("{}::{}", resource_type, prop_name);
        let mut per_region: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (region, region_data) in data {
            if let Some(enum_vals) = region_data.get("enum").and_then(|v| v.as_array()) {
                let vals: Vec<String> = enum_vals.iter().filter_map(|v| v.as_str().map(String::from)).collect();
                if !vals.is_empty() {
                    per_region.insert(region.clone(), vals);
                }
            }
        }
        if !per_region.is_empty() {
            region_enums.insert(map_key, per_region);
        }
    }

    let bytes = serde_json::to_string_pretty(&region_enums)?;
    fs::write(output_dir.join("region_enums.json"), bytes.as_bytes())?;
    info!("Compiled {} regional enum overrides -> region_enums.json", region_enums.len());
    Ok(())
}

/// Merge all extension files into a single extensions.json keyed by resource type.
fn generate_extension_data(upstream_dir: &Path, output_dir: &Path) -> anyhow::Result<()> {
    let ext_dir = upstream_dir.join("extensions");
    anyhow::ensure!(ext_dir.is_dir(), "Required extensions directory not found: {}", ext_dir.display());
    let mut extensions: BTreeMap<String, serde_json::Value> = BTreeMap::new();
    for entry in fs::read_dir(&ext_dir)? {
        let path = entry?.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.ends_with(".ext.json") {
            continue;
        }
        // Convert filename aws-s3-bucket.ext.json → AWS::S3::Bucket
        let type_name = name
            .trim_end_matches(".ext.json")
            .split('-')
            .map(|seg| {
                let mut c = seg.chars();
                match c.next() {
                    Some(first) => first.to_uppercase().to_string() + c.as_str(),
                    None => String::new(),
                }
            })
            .collect::<Vec<_>>()
            .join("::");
        // Fix: AWS::Ec2::Instance → need proper casing from the actual type names
        // The extension JSON itself doesn't contain the type name, so we use the filename convention.
        let content = fs::read_to_string(&path)
            .map_err(|source| anyhow::anyhow!("failed to read required {}: {}", path.display(), source))?;
        let json = serde_json::from_str::<serde_json::Value>(&content)
            .map_err(|source| anyhow::anyhow!("failed to parse required {}: {}", path.display(), source))?;
        extensions.insert(type_name, json);
    }
    anyhow::ensure!(!extensions.is_empty(), "No extension files found in {}", ext_dir.display());
    let bytes = serde_json::to_string_pretty(&extensions)?;
    fs::write(output_dir.join("extensions.json"), bytes.as_bytes())?;
    info!("Compiled {} resource type extensions -> extensions.json", extensions.len());
    Ok(())
}

fn apply_gather_semantic_corrections(rule_id: &str, schema: &mut serde_json::Value) -> anyhow::Result<()> {
    if rule_id == "W3664" {
        // Cross-region delivery to Lambda can require a regional SNS service principal.
        let sns = schema
            .pointer_mut(
                "/cfnGather/schema/then/properties/permission/properties/principal/pattern/$lookup/map/AWS::SNS::Topic",
            )
            .ok_or_else(|| anyhow::anyhow!("{rule_id}: missing SNS service principal pattern"))?;
        const GLOBAL: &str = r"^sns\.amazonaws\.com$";
        const REGIONAL: &str = r"^sns(\.[a-z]{2}(-gov|-iso[a-z]?)?-[a-z]+-[0-9]+)?\.amazonaws\.com$";
        match sns.as_str() {
            Some(GLOBAL) => *sns = serde_json::Value::String(REGIONAL.to_string()),
            Some(REGIONAL) => {}
            _ => anyhow::bail!("{rule_id}: unexpected SNS service principal pattern: {sns}"),
        }
        return Ok(());
    }
    if rule_id != "E3712" {
        return Ok(());
    }
    let maximum_schema = schema
        .pointer_mut("/cfnGather/schema/then/properties/asg/properties/MaxSize")
        .and_then(serde_json::Value::as_object_mut)
        .ok_or_else(|| anyhow::anyhow!("{rule_id}: missing Auto Scaling maximum schema"))?;
    let expected_minimum = serde_json::json!({"$data": "/asg/MinSize"});
    if let Some(minimum) = maximum_schema.get(keywords::MINIMUM) {
        anyhow::ensure!(
            !maximum_schema.contains_key(keywords::EXCLUSIVE_MINIMUM),
            "{rule_id}: maximum schema has both inclusive and exclusive minimum constraints"
        );
        anyhow::ensure!(minimum == &expected_minimum, "{rule_id}: unexpected inclusive minimum constraint: {minimum}");
        return Ok(());
    }
    let exclusive_minimum = maximum_schema
        .get(keywords::EXCLUSIVE_MINIMUM)
        .ok_or_else(|| anyhow::anyhow!("{rule_id}: missing minimum constraint"))?;
    anyhow::ensure!(
        exclusive_minimum == &expected_minimum,
        "{rule_id}: unexpected exclusive minimum constraint: {exclusive_minimum}"
    );
    maximum_schema.remove(keywords::EXCLUSIVE_MINIMUM);
    maximum_schema.insert(keywords::MINIMUM.to_string(), expected_minimum);
    Ok(())
}

/// Preserve non-standard gather schemas with their exact rule ownership. These
/// schemas depend on cross-resource context and cannot be represented by the
/// compiled JSON Schema model used for ordinary targeted extensions.
fn generate_gather_extension_data(
    upstream_dir: &Path,
    output_dir: &Path,
    handwritten_dir: &Path,
) -> anyhow::Result<()> {
    let manifest_path = upstream_dir.join("extensions").join(EXTENSION_MANIFEST_FILE);
    let entries = read_schema_extensions(&manifest_path, handwritten_dir)?;
    let mut gather_extensions: BTreeMap<String, Vec<serde_json::Value>> = BTreeMap::new();
    for entry in entries {
        let Some(raw_schema) = entry.get("schema").filter(|schema| schema.get("cfnGather").is_some()) else {
            continue;
        };
        let resource_type = entry
            .get("resourceType")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("gather extension is missing resourceType"))?;
        let target_path = entry
            .get("targetPath")
            .and_then(serde_json::Value::as_array)
            .ok_or_else(|| anyhow::anyhow!("{resource_type}: gather extension is missing targetPath"))?;
        anyhow::ensure!(target_path.is_empty(), "{resource_type}: nested gather extension targets are not supported");
        let rule_id = entry
            .get("ruleId")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("{resource_type}: gather extension is missing ruleId"))?;
        let mut schema = raw_schema.clone();
        apply_gather_semantic_corrections(rule_id, &mut schema)?;
        let all_matches = entry
            .get("allMatches")
            .and_then(serde_json::Value::as_bool)
            .ok_or_else(|| anyhow::anyhow!("{resource_type}: gather extension is missing allMatches"))?;
        gather_extensions.entry(resource_type.to_string()).or_default().push(serde_json::json!({
            "ruleId": rule_id,
            "allMatches": all_matches,
            "schema": schema,
        }));
    }
    anyhow::ensure!(!gather_extensions.is_empty(), "No gather extensions found in {}", manifest_path.display());
    let bytes = serde_json::to_string_pretty(&gather_extensions)?;
    fs::write(output_dir.join("gather_extensions.json"), bytes.as_bytes())?;
    info!("Compiled {} gather extension resource types -> gather_extensions.json", gather_extensions.len());
    Ok(())
}

/// Read the raw step functions state machine schema from upstream, flatten nested
/// definitions and composition `$ref`s so `compile_schema` can handle it, compile,
/// and write the result to the schema-validator output directory.
pub fn compile_step_functions_schema(upstream_dir: &Path, output_dir: &Path) -> anyhow::Result<()> {
    let raw_path = upstream_dir.join("step_functions_statemachine.json");
    let content = fs::read_to_string(&raw_path)
        .map_err(|source| anyhow::anyhow!("failed to read required {}: {}", raw_path.display(), source))?;
    let mut schema: serde_json::Value = serde_json::from_str(&content)?;

    flatten_sf_schema(&mut schema);

    schema.as_object_mut().unwrap().insert(
        "typeName".into(),
        serde_json::Value::String("AWS::StepFunctions::StateMachine::DefinitionBody".into()),
    );

    let compiled =
        compile_schema_with("AWS::StepFunctions::StateMachine::DefinitionBody", &schema, RefSiblings::Ignore);
    let json = serde_json::to_string_pretty(&compiled)?;
    fs::write(output_dir.join("step_functions_definition_schema.json"), json.as_bytes())?;
    info!("Compiled Step Functions definition schema -> step_functions_definition_schema.json");
    Ok(())
}

/// Flatten the step functions JSON schema in-place so it only uses top-level
/// `#/definitions/<name>` refs that `compile_schema`/`compile_prop` can resolve.
///
/// 1. Hoist nested definitions (e.g. `choice.definitions.X`) to top-level as `choice__X`
/// 2. Create a synthetic `__root` definition for `#/` self-references
/// 3. Merge composition `$ref`s (where a definition has `$ref` + its own properties/allOf)
/// 4. Rewrite all `$ref` pointers to use the flattened names
fn flatten_sf_schema(schema: &mut serde_json::Value) {
    let mut hoisted: Vec<(String, serde_json::Value)> = Vec::new();
    if let Some(defs) = schema.get_mut("definitions").and_then(|v| v.as_object_mut()) {
        for (parent_name, def_val) in defs.iter_mut() {
            if let Some(nested) = def_val.get("definitions").cloned() {
                if let Some(nested_obj) = nested.as_object() {
                    for (child_name, child_val) in nested_obj {
                        hoisted.push((format!("{}__{}", parent_name, child_name), child_val.clone()));
                    }
                }
                def_val.as_object_mut().unwrap().remove("definitions");
            }
        }
        for (name, val) in hoisted {
            defs.insert(name, val);
        }
    }

    let mut root_def = serde_json::Map::new();
    for key in &["properties", "required", "additionalProperties", "type"] {
        if let Some(v) = schema.get(*key) {
            root_def.insert((*key).to_string(), v.clone());
        }
    }
    if let Some(defs) = schema.get_mut("definitions").and_then(|v| v.as_object_mut()) {
        defs.insert("__root".into(), serde_json::Value::Object(root_def));
    }

    let defs_snapshot = schema.get("definitions").cloned().unwrap_or_default();
    if let Some(defs_obj) = defs_snapshot.as_object()
        && let Some(defs_mut) = schema.get_mut("definitions").and_then(|v| v.as_object_mut())
    {
        for (_name, def_val) in defs_mut.iter_mut() {
            let def_obj = match def_val.as_object_mut() {
                Some(o) => o,
                None => continue,
            };
            let ref_target = match def_obj.get("$ref").and_then(|v| v.as_str()) {
                Some(r) => r.to_string(),
                None => continue,
            };
            // Only merge if this definition has its own content beyond just `$ref`
            if def_obj.len() <= 1 {
                continue;
            }
            let target_name = match ref_target.strip_prefix("#/definitions/") {
                Some(n) => n,
                None => continue,
            };
            let target = match defs_obj.get(target_name) {
                Some(t) => t.clone(),
                None => continue,
            };
            def_obj.remove("$ref");
            if let Some(target_all_of) = target.get("allOf").and_then(|v| v.as_array()) {
                let all_of = def_obj
                    .entry("allOf")
                    .or_insert_with(|| serde_json::Value::Array(Vec::new()))
                    .as_array_mut()
                    .unwrap();
                for item in target_all_of {
                    all_of.push(item.clone());
                }
            }
            // Merge properties from the referenced definition (don't overwrite existing)
            if let Some(target_props) = target.get("properties").and_then(|v| v.as_object()) {
                let props = def_obj
                    .entry("properties")
                    .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()))
                    .as_object_mut()
                    .unwrap();
                for (k, v) in target_props {
                    if !props.contains_key(k) {
                        props.insert(k.clone(), v.clone());
                    }
                }
            }
            if let Some(target_req) = target.get("required").and_then(|v| v.as_array()) {
                let req = def_obj
                    .entry("required")
                    .or_insert_with(|| serde_json::Value::Array(Vec::new()))
                    .as_array_mut()
                    .unwrap();
                for item in target_req {
                    if !req.contains(item) {
                        req.push(item.clone());
                    }
                }
            }
        }
    }

    rewrite_refs(schema);
}

/// Recursively rewrite `$ref` values:
/// - `#/definitions/X/definitions/Y` → `#/definitions/X__Y`
/// - `#/` → `#/definitions/__root`
fn rewrite_refs(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Object(map) => {
            if let Some(ref_val) = map.get_mut("$ref")
                && let Some(s) = ref_val.as_str().map(String::from)
            {
                if s == "#/" {
                    *ref_val = serde_json::Value::String("#/definitions/__root".into());
                } else if let Some(rest) = s.strip_prefix("#/definitions/")
                    && rest.contains("/definitions/")
                {
                    // e.g. "choice/definitions/Operator" → "choice__Operator"
                    let mangled = rest.replace("/definitions/", "__");
                    *ref_val = serde_json::Value::String(format!("#/definitions/{}", mangled));
                }
            }
            for (_, v) in map.iter_mut() {
                rewrite_refs(v);
            }
        }
        serde_json::Value::Array(arr) => {
            for v in arr.iter_mut() {
                rewrite_refs(v);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::{apply_gather_semantic_corrections, supported_root_constraints};
    use crate::schema_compiler::{RefSiblings, audit_conditionals, compile_schema_with};
    use serde_json::json;

    #[test]
    fn a_new_root_conjunct_can_be_deferred_without_changing_shipped_constraints() {
        let resource = "AWS::Test::Widget";
        let mut schema = json!({"properties":{"Mode":{"type":"string"}}, "allOf":[{"required":["Mode"]}]});
        let shipped = serde_json::to_value(compile_schema_with(resource, &schema, RefSiblings::Ignore)).unwrap();
        let unsupported = json!({"if":{"futureKeyword":true}, "then":{"required":["Other"]}});
        schema["allOf"][0]["if"] = unsupported["if"].clone();
        schema["allOf"][0]["then"] = unsupported["then"].clone();
        schema["allOf"].as_array_mut().unwrap().push(unsupported.clone());
        schema["if"] = unsupported["if"].clone();
        schema["then"] = unsupported["then"].clone();

        for baseline in [Some(&shipped), None] {
            let supported = supported_root_constraints(resource, &schema, baseline).unwrap().unwrap();
            assert_eq!(
                serde_json::to_value(compile_schema_with(resource, &supported, RefSiblings::Ignore)).unwrap(),
                shipped
            );
        }

        schema["allOf"].as_array_mut().unwrap().remove(0);
        assert!(supported_root_constraints(resource, &schema, Some(&shipped)).unwrap().is_none());
    }

    #[test]
    fn unsupported_predicates_inside_root_alternatives_cannot_be_simplified() {
        let schema = json!({"oneOf": [
            {"if":{"futureKeyword":true}, "then":{"required":["Other"]}},
            {"required":["Mode"]}
        ]});
        assert!(supported_root_constraints("AWS::Test::Widget", &schema, None).unwrap().is_none());
    }

    #[test]
    fn unrepresentable_assertions_preserve_ordinary_resources_and_previously_shipped_constraints() {
        use std::collections::HashMap;
        let good = "AWS::Test::Good";
        let future = "AWS::Test::Future";
        let supported = json!({"properties":{"Mode":{"type":"string"}}});
        let shipped = compile_schema_with(future, &supported, RefSiblings::Ignore);
        let baseline =
            std::env::temp_dir().join(format!("data-source-assertion-admission-{}.json", std::process::id()));
        for (incoming, finding) in [
            (
                json!({"properties":{"Items":{"type":"array","items":{"$ref":"external.json#/Mode"}}}}),
                "properties.Items.items uses unsupported reference",
            ),
            (
                json!({"properties":{"Mode":{"type":"string"}}, "not":{"required":["Forbidden"]}}),
                ".not has no representation",
            ),
            (
                json!({"properties":{"Mode":{"type":"string"}}, "minProperties":2}),
                ".minProperties has no representation",
            ),
        ] {
            let mut resources =
                HashMap::from([(good.to_string(), supported.clone()), (future.to_string(), incoming.clone())]);
            std::fs::write(&baseline, b"{}").unwrap();
            let omitted = super::retain_supported_schemas(&mut resources, &baseline).unwrap();
            assert_eq!(resources, HashMap::from([(good.to_string(), supported.clone())]));
            assert!(omitted[future][0].contains(finding));

            std::fs::write(&baseline, serde_json::to_vec(&json!({(future):shipped})).unwrap()).unwrap();
            resources.insert(future.to_string(), incoming);
            let error = super::retain_supported_schemas(&mut resources, &baseline).unwrap_err();
            assert!(error.is::<super::UnsupportedConditionals>());
        }
        for (invalid, finding) in [
            (
                json!({"properties":{"Items":{"items":{"$ref":"#/definitions/Missing"}}}}),
                "missing definition 'Missing'",
            ),
            (json!({"type":["typo", "object"]}), ".type must allow an object"),
        ] {
            let mut resources = HashMap::from([(future.to_string(), invalid)]);
            let error = super::retain_supported_schemas(&mut resources, &baseline).unwrap_err();
            assert!(!error.is::<super::UnsupportedConditionals>());
            assert!(error.to_string().contains(finding));
        }
        std::fs::remove_file(baseline).unwrap();
    }

    #[test]
    fn invalid_conditions_remain_errors_when_they_also_use_an_unknown_keyword() {
        let schema = json!({"if":{"futureKeyword":true, "required":42}, "then":{"required":["Mode"]}});
        let audit = audit_conditionals("AWS::Test::Widget", &schema, &schema);
        assert!(audit.invalid);
        assert!(audit.messages.iter().any(|message| message.contains("required must be an array")));
    }

    #[test]
    fn target_tracking_bounds_use_an_inclusive_minimum() {
        let mut schema = json!({
            "cfnGather": {
                "schema": {
                    "then": {
                        "properties": {
                            "asg": {
                                "properties": {
                                    "MaxSize": {
                                        "exclusiveMinimum": {"$data": "/asg/MinSize"}
                                    }
                                }
                            }
                        }
                    }
                }
            }
        });

        apply_gather_semantic_corrections("E3712", &mut schema).unwrap();

        let maximum = schema.pointer("/cfnGather/schema/then/properties/asg/properties/MaxSize").unwrap();
        assert_eq!(maximum.get("minimum"), Some(&json!({"$data": "/asg/MinSize"})));
        assert!(maximum.get("exclusiveMinimum").is_none());
    }

    #[test]
    fn target_tracking_correction_preserves_the_upstream_inclusive_constraint() {
        let mut schema = target_tracking_maximum(json!({"minimum": {"$data": "/asg/MinSize"}, "type": "integer"}));
        let original = schema.clone();

        apply_gather_semantic_corrections("E3712", &mut schema).unwrap();

        assert_eq!(schema, original);
    }

    #[test]
    fn target_tracking_correction_rejects_a_missing_maximum_schema() {
        let mut schema = json!({"cfnGather": {"schema": {"then": {}}}});

        let error = apply_gather_semantic_corrections("E3712", &mut schema).unwrap_err();

        assert!(error.to_string().contains("missing Auto Scaling maximum schema"));
    }

    #[test]
    fn target_tracking_correction_rejects_a_missing_minimum() {
        let mut schema = target_tracking_maximum(json!({}));
        let original = schema.clone();

        let error = apply_gather_semantic_corrections("E3712", &mut schema).unwrap_err();

        assert!(error.to_string().contains("missing minimum constraint"));
        assert_eq!(schema, original);
    }

    #[test]
    fn target_tracking_correction_rejects_a_changed_data_reference() {
        for (keyword, expected_error) in [
            ("minimum", "unexpected inclusive minimum constraint"),
            ("exclusiveMinimum", "unexpected exclusive minimum constraint"),
        ] {
            let mut schema = target_tracking_maximum(json!({(keyword): {"$data": "/asg/DesiredCapacity"}}));
            let original = schema.clone();

            let error = apply_gather_semantic_corrections("E3712", &mut schema).unwrap_err();

            assert!(error.to_string().contains(expected_error));
            assert_eq!(schema, original);
        }
    }

    #[test]
    fn target_tracking_correction_rejects_ambiguous_bounds() {
        let mut schema = target_tracking_maximum(json!({
            "exclusiveMinimum": {"$data": "/asg/MinSize"},
            "minimum": {"$data": "/asg/MinSize"}
        }));
        let original = schema.clone();

        let error = apply_gather_semantic_corrections("E3712", &mut schema).unwrap_err();

        assert!(error.to_string().contains("both inclusive and exclusive minimum constraints"));
        assert_eq!(schema, original);
    }

    fn target_tracking_maximum(maximum: serde_json::Value) -> serde_json::Value {
        json!({
            "cfnGather": {
                "schema": {
                    "then": {
                        "properties": {
                            "asg": {
                                "properties": {
                                    "MaxSize": maximum
                                }
                            }
                        }
                    }
                }
            }
        })
    }
}

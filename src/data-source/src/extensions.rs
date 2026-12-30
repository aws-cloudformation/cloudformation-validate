use crate::{SyncStats, rule_source_dir_to_name, sha256_hex};
use anyhow::Context;
use log::{debug, error, info};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::Path;

pub const EXTENSION_MANIFEST_FILE: &str = "extension_manifest.json";
pub(crate) const DEDICATED_EXTENSION_DIGESTS: &str = "dedicated_extension_digests.json";

/// Only remove upstream entries whose complete rule contract has been reviewed
/// against the dedicated implementation. Missing entries also require review:
/// an obsolete dedicated check could otherwise reject a deployable template.
pub(crate) fn read_schema_extensions(manifest_path: &Path, handwritten_dir: &Path) -> anyhow::Result<Vec<Value>> {
    #[derive(serde::Deserialize)]
    struct Manifest {
        extensions: Vec<Value>,
    }
    let manifest: Manifest = serde_json::from_slice(
        &fs::read(manifest_path).with_context(|| format!("failed to read {}", manifest_path.display()))?,
    )
    .with_context(|| format!("invalid extension manifest {}", manifest_path.display()))?;
    let digest_path = handwritten_dir.join(DEDICATED_EXTENSION_DIGESTS);
    #[derive(serde::Deserialize)]
    struct ReviewedRule {
        digest: String,
        // Keys are upstream resource/target paths. Values are executed by the engine contract test.
        cases: BTreeMap<String, [String; 3]>,
    }
    let mut reviewed: BTreeMap<String, ReviewedRule> = serde_json::from_slice(
        &fs::read(&digest_path).with_context(|| format!("failed to read {}", digest_path.display()))?,
    )
    .with_context(|| format!("invalid extension digests in {}", digest_path.display()))?;
    let mut dedicated: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut remaining = Vec::new();
    for mut entry in manifest.extensions {
        let rule = entry.get("ruleId").and_then(Value::as_str).ok_or_else(|| anyhow::anyhow!("missing ruleId"))?;
        anyhow::ensure!(rules::lookup_rule(rule).is_some(), "extension rule '{rule}' is not registered");
        let resource = entry.get("resourceType").and_then(Value::as_str).context("missing resourceType")?;
        if let Some(contract) = reviewed.get_mut(rule) {
            let group = dedicated.entry(rule.to_owned()).or_default();
            let path = entry.get("targetPath").and_then(Value::as_array).context("missing targetPath")?;
            let mut target = resource.to_owned();
            for segment in path {
                target.push('/');
                target.push_str(segment.as_str().context("invalid targetPath segment")?);
            }
            anyhow::ensure!(
                contract.cases.remove(&target).is_some(),
                "{rule}: no reviewed dedicated implementation for upstream target {target}"
            );
            entry.sort_all_objects();
            group.push(serde_json::to_string(&entry)?);
            continue;
        }
        anyhow::ensure!(resource != "*", "{rule}: wildcard resource extension is unsupported");
        remaining.push(entry);
    }
    for (rule, mut entries) in dedicated {
        entries.sort_unstable();
        let canonical = format!("[{}]", entries.join(","));
        let digest = sha256_hex(canonical.as_bytes());
        anyhow::ensure!(
            reviewed.remove(&rule).is_some_and(|contract| contract.digest == digest && contract.cases.is_empty()),
            "{rule}: upstream extension entries changed; review the dedicated implementation against {}",
            manifest_path.display()
        );
    }
    anyhow::ensure!(reviewed.is_empty(), "missing upstream entries for dedicated rules: {:?}", reviewed.keys());
    Ok(remaining)
}

/// Extension files that must be extracted as data documents for engine rules
/// (CEL/Rego) to query at runtime. These contain per-region enum data or
/// per-engine/version compatibility data that the engines use for resolved-value
/// checks beyond static literal-value schema validation.
///
/// All other extension files flow into extensions.json as schema patches.
const DATA_DOC_STEMS: &[&str] = &[
    // Per-region instance type / node type / instance class enums
    "cachenodetype_enum",
    "dbclusterinstanceclass_enum",
    "dbinstanceclass_enum",
    "ec2instancetype_enum",
    "instancetype_enum",
    "instancetypeconfig_instancetype_enum",
    "nodeconfiguration_instancetype_enum",
    "nodetype_enum",
    // Per-engine/version compatibility data
    "db_instance_class",
];

fn is_data_document(file_stem: &str) -> bool {
    DATA_DOC_STEMS.iter().any(|s| file_stem.ends_with(s))
}

fn sync_extension_manifest(rule_source_dir: &Path, ext_output_dir: &Path) -> anyhow::Result<()> {
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/extract_extension_manifest.py");
    anyhow::ensure!(script.is_file(), "extension manifest extractor not found at {}", script.display());
    let output_path = ext_output_dir.join(EXTENSION_MANIFEST_FILE);
    let output = crate::checkout::source_python()?
        .arg(&script)
        .arg("--cfn-lint-root")
        .arg(rule_source_dir)
        .arg("--out")
        .arg(output_path)
        .arg("--data-document-suffixes")
        .args(DATA_DOC_STEMS)
        .output()?;
    anyhow::ensure!(
        output.status.success(),
        "extension manifest extractor failed ({}):\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );

    Ok(())
}

pub fn sync_extensions(
    rule_source_dir: &Path,
    ext_output_dir: &Path,
    data_output_dir: &Path,
) -> anyhow::Result<SyncStats> {
    let mut stats = SyncStats::default();
    let ext_src = rule_source_dir.join("src/cfnlint/data/schemas/extensions");

    if !ext_src.exists() {
        anyhow::bail!(
            "Rule-source extensions not found at: {}\nExpected: <rule-source-root>/src/cfnlint/data/schemas/extensions/",
            ext_src.display()
        );
    }

    info!(
        "Syncing extensions: source={} extensions={} data={}",
        ext_src.display(),
        ext_output_dir.display(),
        data_output_dir.display(),
    );

    fs::create_dir_all(ext_output_dir)?;
    fs::create_dir_all(data_output_dir)?;
    sync_extension_manifest(rule_source_dir, ext_output_dir)?;
    let manifest: serde_json::Value = serde_json::from_slice(&fs::read(ext_output_dir.join(EXTENSION_MANIFEST_FILE))?)?;
    let entries = manifest
        .get("extensions")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| anyhow::anyhow!("extension manifest is missing its extensions array"))?;
    let mut manifested_files = HashSet::new();
    for entry in entries {
        let directory = entry.get("sourceDirectory").and_then(serde_json::Value::as_str);
        let filename = entry.get("filename").and_then(serde_json::Value::as_str);
        let (Some(directory), Some(filename)) = (directory, filename) else {
            anyhow::bail!("extension manifest entry is missing its source directory or filename");
        };
        manifested_files.insert((directory, filename));
    }

    let mut removed = 0;
    if let Ok(entries) = fs::read_dir(ext_output_dir) {
        for entry in entries.filter_map(|e| e.ok()) {
            if entry.file_name().to_string_lossy().ends_with(".ext.json") {
                let _ = fs::remove_file(entry.path());
                removed += 1;
            }
        }
    }
    if removed > 0 {
        debug!("Cleaned {} existing extension files", removed);
    }

    let mut type_dirs: Vec<_> = fs::read_dir(&ext_src)?.filter_map(|e| e.ok()).filter(|e| e.path().is_dir()).collect();
    type_dirs.sort_by_key(|e| e.file_name());
    info!("Found {} resource type directories", type_dirs.len());

    let mut codegen_fragments: HashMap<String, Vec<serde_json::Value>> = HashMap::new();
    let mut data_doc_count = 0;

    for entry in type_dirs {
        let dir_name = entry.file_name().to_string_lossy().to_string();
        let out_name = rule_source_dir_to_name(&dir_name);

        let mut json_files: Vec<_> = fs::read_dir(entry.path())?
            .filter_map(|e| e.ok())
            .filter(|e| e.path().extension().and_then(|x| x.to_str()) == Some("json"))
            .collect();
        json_files.sort_by_key(|e| e.file_name());

        for file_entry in json_files {
            let path = file_entry.path();
            let file_stem = path.file_stem().unwrap().to_string_lossy().to_string();

            if is_data_document(&file_stem) {
                debug!("Extracting enum extension {}/{} as data document", dir_name, file_stem);
                match extract_and_write_data_doc(&path, &out_name, &file_stem, data_output_dir) {
                    Ok(()) => {
                        stats.files_written += 1;
                        data_doc_count += 1;
                    }
                    Err(e) => {
                        error!("Failed to extract data doc {}/{}: {}", dir_name, file_stem, e);
                        stats.errors.push(format!("{}:{}: {}", dir_name, file_stem, e));
                    }
                }
            } else {
                let filename = file_entry.file_name().to_string_lossy().to_string();
                if !manifested_files.contains(&(dir_name.as_str(), filename.as_str())) {
                    stats
                        .errors
                        .push(format!("{dir_name}:{filename}: no CfnLintJsonSchema rule declares this extension"));
                    continue;
                }
                match fs::read_to_string(&path) {
                    Ok(content) => match serde_json::from_str::<serde_json::Value>(&content) {
                        Ok(fragment) => {
                            codegen_fragments.entry(out_name.clone()).or_default().push(fragment);
                        }
                        Err(e) => {
                            error!("Failed to parse extension {}/{}: {}", dir_name, file_stem, e);
                            stats.errors.push(format!("{}:{}: parse error: {}", dir_name, file_stem, e));
                        }
                    },
                    Err(e) => {
                        error!("Failed to read extension {}/{}: {}", dir_name, file_stem, e);
                        stats.errors.push(format!("{}:{}: read error: {}", dir_name, file_stem, e));
                    }
                }
            }
        }
    }

    let mut names: Vec<_> = codegen_fragments.keys().cloned().collect();
    names.sort();
    for name in names {
        let fragments = codegen_fragments.remove(&name).unwrap();
        if fragments.is_empty() {
            continue;
        }
        let out_file = ext_output_dir.join(format!("{}.ext.json", name));
        debug!(
            "Writing codegen extension {} ({} fragments) -> {}",
            name,
            fragments.len(),
            out_file.file_name().unwrap().to_string_lossy()
        );
        fs::write(&out_file, serde_json::to_string_pretty(&fragments)?)?;
        stats.files_written += 1;
    }

    info!("Extensions complete: {} codegen, {} data documents", stats.files_written - data_doc_count, data_doc_count);
    Ok(stats)
}

fn extract_and_write_data_doc(
    path: &Path,
    out_name: &str,
    file_stem: &str,
    data_output_dir: &Path,
) -> anyhow::Result<()> {
    let content = fs::read_to_string(path)?;
    let val: serde_json::Value = serde_json::from_str(&content)?;
    let data = extract_enum_data(&val)?;

    let data_key = format!("{}_{}", out_name.replace('-', "_"), file_stem);
    let data_file = data_output_dir.join(format!("{}.json", data_key));
    let wrapped = serde_json::json!({ &data_key: data });
    fs::write(&data_file, serde_json::to_string_pretty(&wrapped)?)?;
    debug!("Wrote data document: {}", data_file.file_name().unwrap().to_string_lossy());
    Ok(())
}

fn extract_enum_data(val: &serde_json::Value) -> anyhow::Result<serde_json::Value> {
    let mut region_data: HashMap<String, Vec<String>> = HashMap::new();
    extract_if_then_enums(val, &mut region_data);
    if region_data.is_empty() {
        return Ok(val.clone());
    }
    let mut result = serde_json::Map::new();
    let mut regions: Vec<_> = region_data.keys().cloned().collect();
    regions.sort();
    for region in regions {
        let mut vals = region_data.remove(&region).unwrap();
        vals.sort();
        vals.dedup();
        result.insert(region, serde_json::json!(vals));
    }
    Ok(serde_json::Value::Object(result))
}

fn extract_if_then_enums(val: &serde_json::Value, out: &mut HashMap<String, Vec<String>>) {
    if let Some(all_of) = val.get("allOf").and_then(|v| v.as_array()) {
        for item in all_of {
            extract_if_then_enums(item, out);
        }
    }
    if let (Some(if_clause), Some(then_clause)) = (val.get("if"), val.get("then")) {
        if let Some(region) = extract_region_from_if(if_clause) {
            let enums = extract_enums_from_value(then_clause);
            if !enums.is_empty() {
                out.entry(region).or_default().extend(enums);
            }
        }
        if let Some(else_clause) = val.get("else") {
            extract_if_then_enums(else_clause, out);
        }
    }
}

fn extract_region_from_if(if_clause: &serde_json::Value) -> Option<String> {
    // The "cfn-lint" key is part of the upstream JSON schema format for region conditions
    if let Some(region_condition) = if_clause.get("cfn-lint")
        && let Some(regions) = region_condition.get("region").and_then(|v| v.as_array())
        && regions.len() == 1
    {
        return regions[0].as_str().map(|s| s.to_string());
    }
    if let Some(funcs) = if_clause.get("functions")
        && let Some(eq) = funcs.get("equals").and_then(|v| v.as_array())
        && eq.len() == 2
    {
        let has_ref = eq.iter().any(|v| {
            v.get("ref").and_then(|r| r.as_str()) == Some("AWS::Region")
                || v.get("Ref").and_then(|r| r.as_str()) == Some("AWS::Region")
        });
        if has_ref {
            for item in eq {
                if let Some(s) = item.as_str() {
                    return Some(s.to_string());
                }
            }
        }
    }
    None
}

fn extract_enums_from_value(val: &serde_json::Value) -> Vec<String> {
    let mut result = Vec::new();
    collect_enum_values(val, &mut result);
    result
}

fn collect_enum_values(val: &serde_json::Value, out: &mut Vec<String>) {
    match val {
        serde_json::Value::Object(map) => {
            if let Some(arr) = map.get("enum").and_then(|v| v.as_array()) {
                for item in arr {
                    if let Some(s) = item.as_str() {
                        out.push(s.to_string());
                    }
                }
            }
            for v in map.values() {
                collect_enum_values(v, out);
            }
        }
        serde_json::Value::Array(arr) => {
            for item in arr {
                collect_enum_values(item, out);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn dedicated_extension_exclusions_require_the_exact_reviewed_entries() {
        let directory = std::env::temp_dir().join(format!("dedicated-extension-review-{}", std::process::id()));
        fs::create_dir_all(&directory).unwrap();
        let digests: Value =
            serde_json::from_str(include_str!("../handwritten/dedicated_extension_digests.json")).unwrap();
        fs::write(directory.join(DEDICATED_EXTENSION_DIGESTS), json!({"E3717": digests["E3717"]}).to_string()).unwrap();
        let file = directory.join(EXTENSION_MANIFEST_FILE);
        let read_entries = |entries: &[Value]| {
            fs::write(&file, json!({"extensions": entries}).to_string()).unwrap();
            read_schema_extensions(&file, &directory)
        };
        let lambda = json!({
            "source": "lmbd/FunctionCapacityProviderTimeout.py", "filename": "capacity_provider_timeout.json",
            "ruleSourceSha256": "00e31073a8a769d83822d981b33f36e21faa4282ab6c64c08f9fc6b8f52796a2",
            "sourceDirectory": "aws_lambda_function", "allMatches": false, "ruleId": "E3717",
            "resourceType": "AWS::Lambda::Function", "targetPath": [],
            "schema": {"then":{"properties":{"Timeout":{"maximum":1800}}},"if":{"not":{"required":["CapacityProviderConfig"]}}}
        });
        let mut sam = lambda.clone();
        sam["resourceType"] = json!("AWS::Serverless::Function");
        let ordinary = json!({"ruleId":"E3615", "resourceType":"AWS::CloudWatch::Alarm", "targetPath":[],
            "allMatches":false, "schema":{"type":"object"}});
        assert_eq!(read_entries(&[sam.clone(), ordinary.clone(), lambda.clone()]).unwrap(), [ordinary]);

        for (field, change) in [
            ("resourceType", json!("AWS::Test::Different")),
            ("targetPath", json!(["Timeout"])),
            ("allMatches", json!(true)),
            ("schema", json!({"cfnGather":{}})),
            ("source", json!("different.py")),
            ("ruleSourceSha256", json!("changed preprocessing")),
        ] {
            let mut changed = lambda.clone();
            changed[field] = change;
            let error = read_entries(&[sam.clone(), changed]).unwrap_err();
            assert!(error.to_string().contains("E3717"), "{field}: {error}");
        }
        for drift in [vec![], vec![lambda.clone()], vec![sam.clone(), lambda.clone(), lambda]] {
            let error = read_entries(&drift).unwrap_err();
            assert!(error.to_string().contains("E3717"), "{error}");
        }
        fs::remove_dir_all(&directory).unwrap();
    }
}

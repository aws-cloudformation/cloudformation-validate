use crate::{SyncStats, rule_source_dir_to_name};
use log::{debug, error, info};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::Path;

/// How the extension sync carries a fragment into the generated data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtensionFragmentKind {
    /// Extracted into its own data document for engine rules to read.
    DataDocument,
    /// Merged into its directory's extension file and compiled as a schema.
    SchemaFragment,
}

/// A fragment as the extension sync read it.
#[derive(Debug, Clone, PartialEq)]
pub struct SyncedExtensionFragment {
    pub kind: ExtensionFragmentKind,
    pub content: serde_json::Value,
}

/// Every fragment the extension sync read, keyed by its `<directory>/<file>.json`
/// path below the rule-source extensions directory.
pub type SyncedExtensionFragments = BTreeMap<String, SyncedExtensionFragment>;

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

pub(crate) fn is_data_document(file_stem: &str) -> bool {
    DATA_DOC_STEMS.iter().any(|s| file_stem.ends_with(s))
}

pub fn sync_extensions(
    rule_source_dir: &Path,
    ext_output_dir: &Path,
    data_output_dir: &Path,
) -> anyhow::Result<(SyncStats, SyncedExtensionFragments)> {
    let mut stats = SyncStats::default();
    let mut synced_fragments = SyncedExtensionFragments::new();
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
            let file_name = file_entry.file_name().to_string_lossy().to_string();
            let Some(file_stem) = path.file_stem().map(|stem| stem.to_string_lossy().to_string()) else {
                stats.errors.push(format!("{}:{}: extension file has no name stem", dir_name, file_name));
                continue;
            };
            let fragment = match read_fragment(&path) {
                Ok(fragment) => fragment,
                Err(e) => {
                    error!("Failed to load extension {}/{}: {}", dir_name, file_stem, e);
                    stats.errors.push(format!("{}:{}: {}", dir_name, file_stem, e));
                    continue;
                }
            };

            let kind = if is_data_document(&file_stem) {
                debug!("Extracting enum extension {}/{} as data document", dir_name, file_stem);
                match write_data_doc(&fragment, &out_name, &file_stem, data_output_dir) {
                    Ok(()) => {
                        stats.files_written += 1;
                        data_doc_count += 1;
                    }
                    Err(e) => {
                        error!("Failed to extract data doc {}/{}: {}", dir_name, file_stem, e);
                        stats.errors.push(format!("{}:{}: {}", dir_name, file_stem, e));
                    }
                }
                ExtensionFragmentKind::DataDocument
            } else {
                codegen_fragments.entry(out_name.clone()).or_default().push(fragment.clone());
                ExtensionFragmentKind::SchemaFragment
            };
            synced_fragments
                .insert(format!("{dir_name}/{file_name}"), SyncedExtensionFragment { kind, content: fragment });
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
    Ok((stats, synced_fragments))
}

fn read_fragment(path: &Path) -> anyhow::Result<serde_json::Value> {
    let content = fs::read_to_string(path).map_err(|e| anyhow::anyhow!("read error: {e}"))?;
    serde_json::from_str(&content).map_err(|e| anyhow::anyhow!("parse error: {e}"))
}

fn write_data_doc(
    fragment: &serde_json::Value,
    out_name: &str,
    file_stem: &str,
    data_output_dir: &Path,
) -> anyhow::Result<()> {
    let data = extract_enum_data(fragment)?;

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
    if let Some(region_condition) = if_clause.get("cfn-lint") {
        if let Some(regions) = region_condition.get("region").and_then(|v| v.as_array()) {
            if regions.len() == 1 {
                return regions[0].as_str().map(|s| s.to_string());
            }
        }
    }
    if let Some(funcs) = if_clause.get("functions") {
        if let Some(eq) = funcs.get("equals").and_then(|v| v.as_array()) {
            if eq.len() == 2 {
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
    use std::path::PathBuf;

    const EXTENSIONS_BELOW_ROOT: &str = "src/cfnlint/data/schemas/extensions";

    fn scratch_rule_source(name: &str) -> (PathBuf, PathBuf) {
        let root = std::env::temp_dir().join(format!("data_source_extensions_{}_{name}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let queue_directory = root.join("rule-source").join(EXTENSIONS_BELOW_ROOT).join("aws_test_queue");
        fs::create_dir_all(&queue_directory).expect("scratch extensions directory");
        (root, queue_directory)
    }

    #[test]
    fn sync_records_every_fragment_by_source_with_its_kind_and_content() {
        let (root, queue_directory) = scratch_rule_source("kinds");
        let queue_dlq =
            json!({ "if": { "required": ["RedrivePolicy"] }, "then": { "required": ["VisibilityTimeout"] } });
        let instance_types = json!({
            "allOf": [{
                "if": { "cfn-lint": { "region": ["us-east-1"] } },
                "then": { "properties": { "InstanceType": { "enum": ["t3.micro"] } } }
            }]
        });
        fs::write(queue_directory.join("queue_dlq.json"), queue_dlq.to_string()).expect("fragment");
        fs::write(queue_directory.join("instancetype_enum.json"), instance_types.to_string()).expect("fragment");
        fs::write(queue_directory.join("README.md"), "not a fragment").expect("non-fragment file");

        let (stats, synced) = sync_extensions(&root.join("rule-source"), &root.join("extensions"), &root.join("data"))
            .expect("sync runs");

        assert!(stats.errors.is_empty(), "unexpected errors: {:?}", stats.errors);
        assert_eq!(
            synced,
            SyncedExtensionFragments::from([
                (
                    "aws_test_queue/instancetype_enum.json".to_string(),
                    SyncedExtensionFragment { kind: ExtensionFragmentKind::DataDocument, content: instance_types },
                ),
                (
                    "aws_test_queue/queue_dlq.json".to_string(),
                    SyncedExtensionFragment { kind: ExtensionFragmentKind::SchemaFragment, content: queue_dlq.clone() },
                ),
            ])
        );
        let merged = fs::read_to_string(root.join("extensions/aws-test-queue.ext.json")).expect("merged extensions");
        assert_eq!(serde_json::from_str::<serde_json::Value>(&merged).expect("JSON"), json!([queue_dlq]));
        let data_document =
            fs::read_to_string(root.join("data/aws_test_queue_instancetype_enum.json")).expect("data document");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&data_document).expect("JSON"),
            json!({ "aws_test_queue_instancetype_enum": { "us-east-1": ["t3.micro"] } })
        );
    }

    #[test]
    fn sync_reports_an_unparsable_fragment_and_does_not_record_it() {
        let (root, queue_directory) = scratch_rule_source("unparsable");
        fs::write(queue_directory.join("broken.json"), "{ not json").expect("fragment");

        let (stats, synced) = sync_extensions(&root.join("rule-source"), &root.join("extensions"), &root.join("data"))
            .expect("sync runs");

        assert_eq!(stats.errors.len(), 1, "{:?}", stats.errors);
        assert!(stats.errors[0].starts_with("aws_test_queue:broken: parse error"), "{}", stats.errors[0]);
        assert!(synced.is_empty(), "an unreadable fragment must not reach the ownership gate");
    }
}

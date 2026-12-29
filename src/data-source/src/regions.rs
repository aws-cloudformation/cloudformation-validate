use crate::SyncStats;
use anyhow::Context;
use log::{debug, error, info};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

/// Build `region_resource_types.json` from the per-region provider maps written
/// by the schema download (`upstream/providers/{region}.json`). Each provider
/// map is `{ resource_type: content_hash }`; we only need the set of type names
/// valid in each region, so the hashes are discarded here.
pub fn sync_regions(providers_dir: &Path, data_output_dir: &Path) -> anyhow::Result<SyncStats> {
    let mut stats = SyncStats::default();

    if !providers_dir.exists() {
        anyhow::bail!("Provider maps not found at: {}\nRun the schema download first.", providers_dir.display());
    }

    info!("Syncing regions: source={} output={}", providers_dir.display(), data_output_dir.display());
    fs::create_dir_all(data_output_dir)?;

    let mut region_map = BTreeMap::new();
    let mut files = fs::read_dir(providers_dir)?.collect::<std::io::Result<Vec<_>>>()?;
    files.sort_by_key(|e| e.file_name());
    info!("Found {} provider files", files.len());

    for entry in files {
        let path = entry.path();
        // SAM types apply in every region and have their own source.
        if path.extension().is_none_or(|ext| ext != "json") || entry.file_name() == "sam.json" {
            continue;
        }
        let region = path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .with_context(|| format!("invalid regional provider filename {}", path.display()))?;

        let types = match fs::read(&path).and_then(|content| parse_provider_map(&content)) {
            Ok(t) => t,
            Err(e) => {
                error!("Failed to parse provider file {}: {}", region, e);
                stats.errors.push(format!("{}: {}", region, e));
                continue;
            }
        };

        debug!("Parsed region {} -> {} resource types", region, types.len());
        let mut type_set = serde_json::Map::new();
        for t in types {
            type_set.insert(t, serde_json::Value::Bool(true));
        }
        region_map.insert(region.to_string(), type_set);
        stats.files_written += 1;
    }

    if !stats.errors.is_empty() {
        return Ok(stats);
    }
    anyhow::ensure!(!region_map.is_empty(), "no regional provider maps in {}", providers_dir.display());
    let out_file = data_output_dir.join("region_resource_types.json");
    let output = serde_json::json!({ "region_resource_types": region_map });
    fs::write(&out_file, serde_json::to_string_pretty(&output)?)?;
    info!("Wrote {}", out_file.display());

    Ok(stats)
}

/// Every key in a regional provider map is a registered type, regardless of publisher.
fn parse_provider_map(content: &[u8]) -> std::io::Result<Vec<String>> {
    let providers: BTreeMap<String, String> = serde_json::from_slice(content)?;
    if providers.is_empty() {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "region has no resource types"));
    }
    Ok(providers.into_keys().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn regional_availability_includes_every_registered_namespace() {
        let providers = br#"{"AWS::S3::Bucket":"one","AMZN::SDC::Deployment":"two","Alexa::ASK::Skill":"three"}"#;
        assert_eq!(
            parse_provider_map(providers).unwrap(),
            ["AMZN::SDC::Deployment", "AWS::S3::Bucket", "Alexa::ASK::Skill"]
        );
    }

    #[test]
    fn empty_region_keeps_the_previous_regional_availability_data() {
        let directory = std::env::temp_dir().join(format!("cfn-provider-regions-{}", std::process::id()));
        let providers = directory.join("providers");
        let output = directory.join("data");
        fs::create_dir_all(&providers).unwrap();
        fs::write(providers.join("us-east-1.json"), br#"{"AWS::SQS::Queue":"queue"}"#).unwrap();
        let regional_data = output.join("region_resource_types.json");
        sync_regions(&providers, &output).unwrap().fail_on_errors("Regions").unwrap();
        let previous = fs::read(&regional_data).unwrap();

        fs::write(providers.join("eu-west-1.json"), b"{}").unwrap();
        let error = sync_regions(&providers, &output).unwrap().fail_on_errors("Regions").unwrap_err();
        assert!(error.to_string().contains("eu-west-1: region has no resource types"));
        assert_eq!(fs::read(regional_data).unwrap(), previous);
        fs::remove_dir_all(directory).unwrap();
    }
}

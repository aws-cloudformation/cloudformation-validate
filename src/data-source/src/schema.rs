use crate::SyncStats;
use crate::source_versions::RESOURCE_SCHEMA_SOURCE;
use anyhow::Context;
use chrono::DateTime;
use log::{debug, info};
use serde::Deserialize;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{Cursor, ErrorKind};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Enhanced CloudFormation provider schemas, the same artifact cfn-lint consumes.
/// The archive is fully assembled: every provider/extension patch is already
/// applied to each resource schema, so no separate patch pass is needed. It is
/// laid out as `providers/{region}.json` (resource-type → content hash) plus
/// `resources/{hash}.json` (the schema bodies).
const PROVIDER_RELEASE_URL: &str =
    "https://api.github.com/repos/aws-cloudformation/resource-provider-enhanced-schemas/releases/tags/latest";
const PROVIDER_ASSET_PREFIX: &str =
    "https://api.github.com/repos/aws-cloudformation/resource-provider-enhanced-schemas/releases/assets/";
const ARCHIVE_NAME: &str = "schemas-cfn-lint.zip";
const VERSION_NAME: &str = "version.json";
const SAM_SCHEMA_URL: &str = "https://raw.githubusercontent.com/aws/serverless-application-model/refs/heads/develop/samtranslator/schema/schema.json";

#[derive(Deserialize)]
struct ProviderRelease {
    assets: Vec<ReleaseAsset>,
}

#[derive(Deserialize)]
struct ReleaseAsset {
    name: String,
    id: u64,
    state: String,
    updated_at: String,
    digest: Option<String>,
}

impl ProviderRelease {
    fn uploaded_asset(&self, name: &str) -> anyhow::Result<&ReleaseAsset> {
        let mut matches = self.assets.iter().filter(|asset| asset.name == name);
        let asset = matches.next().ok_or_else(|| {
            TemporarySchemaDownload(format!("{name} is missing from {PROVIDER_RELEASE_URL} during publication"))
        })?;
        anyhow::ensure!(matches.next().is_none(), "duplicate asset {name} in {PROVIDER_RELEASE_URL}");
        if asset.state == "starter" {
            return Err(TemporarySchemaDownload(format!("{name} is still uploading to {PROVIDER_RELEASE_URL}")).into());
        }
        anyhow::ensure!(
            asset.state == "uploaded" && asset.id != 0,
            "invalid asset metadata for {name} in {PROVIDER_RELEASE_URL}"
        );
        Ok(asset)
    }

    fn schema_assets(&self) -> anyhow::Result<(&ReleaseAsset, &ReleaseAsset)> {
        let archive = self.uploaded_asset(ARCHIVE_NAME)?;
        let version = self.uploaded_asset(VERSION_NAME)?;
        let uploaded = |asset: &ReleaseAsset| {
            DateTime::parse_from_rfc3339(&asset.updated_at)
                .with_context(|| format!("invalid updated_at for {} in {PROVIDER_RELEASE_URL}", asset.name))
        };
        // The upstream publisher replaces the archive first and version.json last. The API
        // timestamps have one-second precision; equal timestamps cannot establish that order.
        if uploaded(archive)? >= uploaded(version)? {
            return Err(TemporarySchemaDownload(format!(
                "{PROVIDER_RELEASE_URL} lists archive {} at {} without a later version asset ({} at {})",
                archive.id, archive.updated_at, version.id, version.updated_at
            ))
            .into());
        }
        Ok((archive, version))
    }
}

impl ReleaseAsset {
    fn download(&self) -> anyhow::Result<Vec<u8>> {
        let url = format!("{PROVIDER_ASSET_PREFIX}{}", self.id);
        let body = download_schema_bytes(&url, "application/octet-stream")?;
        self.verify_digest(&body).with_context(|| format!("failed to verify {} from {url}", self.name))?;
        Ok(body)
    }

    fn verify_digest(&self, body: &[u8]) -> anyhow::Result<()> {
        let expected = self
            .digest
            .as_deref()
            .and_then(|d| d.strip_prefix("sha256:"))
            .context("release asset is missing its SHA-256 digest")?;
        anyhow::ensure!(
            expected.len() == 64 && expected.bytes().all(|b| b.is_ascii_hexdigit()),
            "invalid release asset SHA-256 digest"
        );
        let actual = Sha256::digest(body).iter().map(|b| format!("{b:02x}")).collect::<String>();
        anyhow::ensure!(
            actual.eq_ignore_ascii_case(expected),
            "release asset SHA-256 mismatch: expected {expected}, received {actual}"
        );
        Ok(())
    }
}

#[derive(Deserialize)]
struct ResourceSchemaVersion {
    schema_date: String,
}

fn parse_resource_schema_version(body: &[u8]) -> anyhow::Result<String> {
    let document: ResourceSchemaVersion = serde_json::from_slice(body)
        .context("enhanced schema version response is not a valid JSON object with string field schema_date")?;
    let version = document.schema_date.trim();
    anyhow::ensure!(!version.is_empty(), "enhanced schema version has a blank schema_date");
    DateTime::parse_from_rfc3339(version)
        .map_err(|error| anyhow::anyhow!("enhanced schema version has an invalid schema_date: {error}"))?;
    Ok(format!("{RESOURCE_SCHEMA_SOURCE}@{version}"))
}

/// A failed schema download that may succeed when repeated with fresh upstream data.
#[derive(Debug)]
pub struct TemporarySchemaDownload(String);

impl std::fmt::Display for TemporarySchemaDownload {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for TemporarySchemaDownload {}

fn schema_download_error(url: &str, error: ureq::Error) -> anyhow::Error {
    let retryable = match &error {
        ureq::Error::StatusCode(404) => url.starts_with(PROVIDER_ASSET_PREFIX),
        ureq::Error::StatusCode(408 | 429 | 500..=599)
        | ureq::Error::Timeout(_)
        | ureq::Error::HostNotFound
        | ureq::Error::ConnectionFailed => true,
        ureq::Error::Io(error) => matches!(
            error.kind(),
            ErrorKind::ConnectionRefused
                | ErrorKind::ConnectionReset
                | ErrorKind::ConnectionAborted
                | ErrorKind::NotConnected
                | ErrorKind::HostUnreachable
                | ErrorKind::NetworkUnreachable
                | ErrorKind::NetworkDown
                | ErrorKind::BrokenPipe
                | ErrorKind::TimedOut
                | ErrorKind::UnexpectedEof
                // The system resolver returns Other for DNS lookup failures.
                | ErrorKind::Other
        ),
        _ => false,
    };
    let context = format!("failed to download schema data from {url}");
    let error = anyhow::Error::new(error);
    if retryable { error.context(TemporarySchemaDownload(context)) } else { error.context(context) }
}

fn download_schema_bytes(url: &str, accept: &str) -> anyhow::Result<Vec<u8>> {
    // Bound each attempt, including redirects and body reads, so a stalled upstream can be retried.
    let mut response = ureq::get(url)
        .header("Accept", accept)
        .config()
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(120)))
        .build()
        .call()
        .map_err(|error| schema_download_error(url, error))?;
    if !response.status().is_success() {
        let status = response.status().as_u16();
        if (url == PROVIDER_RELEASE_URL || url.starts_with(PROVIDER_ASSET_PREFIX)) && github_rate_limited(&mut response)
        {
            return Err(TemporarySchemaDownload(format!(
                "GitHub rate limit (HTTP {status}) downloading schema data from {url}"
            ))
            .into());
        }
        return Err(schema_download_error(url, ureq::Error::StatusCode(status)));
    }
    response.into_body().read_to_vec().map_err(|error| schema_download_error(url, error))
}

// GitHub uses 403 for both permission errors and API rate limits. Only a rate limit
// is transient. A secondary limit may be reported solely in the response body.
fn github_rate_limited(response: &mut ureq::http::Response<ureq::Body>) -> bool {
    response.status().as_u16() == 403
        && (response.headers().get("x-ratelimit-remaining").is_some_and(|remaining| remaining == "0")
            || response.headers().contains_key("retry-after")
            || response
                .body_mut()
                .with_config()
                .limit(8192)
                .read_to_string()
                .is_ok_and(|body| body.contains("secondary rate limit")))
}

fn download_provider_release() -> anyhow::Result<(Vec<u8>, String)> {
    let metadata = download_schema_bytes(PROVIDER_RELEASE_URL, "application/vnd.github+json")?;
    let release: ProviderRelease = serde_json::from_slice(&metadata)
        .with_context(|| format!("invalid schema release metadata from {PROVIDER_RELEASE_URL}"))?;
    let (archive, version) = release.schema_assets()?;
    let resource_schema_version = parse_resource_schema_version(&version.download()?)
        .with_context(|| format!("failed to parse {VERSION_NAME} from {PROVIDER_ASSET_PREFIX}{}", version.id))?;
    Ok((archive.download()?, resource_schema_version))
}

/// Download and assemble CloudFormation schemas into `upstream_dir`.
///
/// Writes one schema file per resource type to `upstream/schemas/` (keyed by
/// type name, preferring the us-east-1 variant when a type appears in multiple
/// regions) and the per-region type→hash maps to `upstream/providers/`, then
/// appends the region-independent SAM resource schemas.
pub fn download_schemas(upstream_dir: &Path) -> anyhow::Result<(SyncStats, String)> {
    let mut stats = SyncStats::default();
    let schemas_out = schema_dir(upstream_dir);
    let providers_out = providers_dir(upstream_dir);
    fs::create_dir_all(&schemas_out)?;
    fs::create_dir_all(&providers_out)?;

    info!("Downloading enhanced schemas from {PROVIDER_RELEASE_URL}");
    let (bytes, resource_schema_version) = download_provider_release()?;
    info!("Downloaded {} bytes, reading archive", bytes.len());

    let mut archive = zip::ZipArchive::new(Cursor::new(bytes))
        .with_context(|| format!("{ARCHIVE_NAME} from {PROVIDER_RELEASE_URL} is not a valid ZIP"))?;

    // Pass 1: read every provider map (region → {type_name: content_hash}) and
    // persist it for the region-resource-type sync. Build a single type→hash map,
    // preferring us-east-1 so multi-region types resolve deterministically.
    // `providers/sam.json` is the region-independent SAM type→hash pointer, not a
    // region map. SAM resource schemas are sourced from the SAM model below
    // (download_sam_schemas), so exclude it from both the region maps and the
    // type→hash set the resource schemas are written from.
    let mut region_files: Vec<String> = archive
        .file_names()
        .map(|name| {
            name.context("enhanced schema archive contains an invalid entry name").map(|name| name.into_owned())
        })
        .collect::<anyhow::Result<Vec<_>>>()?
        .into_iter()
        .filter(|n| n.starts_with("providers/") && n.ends_with(".json") && n != "providers/sam.json")
        .collect();
    // Read us-east-1 first so its hash wins for any type present in several regions.
    region_files.sort_by_key(|n| (!n.ends_with("/us-east-1.json"), n.clone()));

    let mut type_to_hash: BTreeMap<String, String> = BTreeMap::new();
    for name in &region_files {
        let mut entry =
            archive.by_name(name).with_context(|| format!("failed to read provider map archive entry {name}"))?;
        let map: BTreeMap<String, String> = serde_json::from_reader(&mut entry).with_context(|| {
            format!("provider map archive entry {name} is not a valid string-to-string JSON object")
        })?;
        drop(entry);
        for (type_name, hash) in &map {
            type_to_hash.entry(type_name.clone()).or_insert_with(|| hash.clone());
        }
        let region = Path::new(name).file_name().and_then(|f| f.to_str()).unwrap_or(name);
        fs::write(providers_out.join(region), serde_json::to_string_pretty(&map)?)?;
    }
    info!("Read {} region provider maps, {} distinct resource types", region_files.len(), type_to_hash.len());

    // Pass 2: write one schema file per resource type, looked up by content hash.
    // A provider map that references a hash absent from the archive is a corrupt
    // or truncated download - fail rather than silently dropping the type.
    for (type_name, hash) in &type_to_hash {
        let resource_path = format!("resources/{hash}.json");
        let mut entry = archive.by_name(&resource_path).with_context(|| {
            format!("provider map references {resource_path} for {type_name}, but the archive entry could not be read")
        })?;
        let schema: Value = serde_json::from_reader(&mut entry).with_context(|| {
            format!("resource schema archive entry {resource_path} for {type_name} is not valid JSON")
        })?;
        drop(entry);
        let filename = type_name.replace("::", "-").to_lowercase();
        fs::write(schemas_out.join(format!("{filename}.json")), serde_json::to_string_pretty(&schema)?)?;
        stats.files_written += 1;
    }
    info!("Wrote {} resource type schemas to {}", stats.files_written, schemas_out.display());

    let sam_count = download_sam_schemas(&schemas_out)?;
    stats.files_written += sam_count;
    info!("Wrote {} SAM resource type schemas", sam_count);

    Ok((stats, resource_schema_version))
}

fn download_sam_schemas(output_dir: &Path) -> anyhow::Result<usize> {
    info!("Downloading SAM schema from {}", SAM_SCHEMA_URL);
    let body = download_schema_bytes(SAM_SCHEMA_URL, "application/json")?;
    let schema: Value = serde_json::from_slice(&body)
        .with_context(|| format!("SAM schema response from {SAM_SCHEMA_URL} is not valid JSON"))?;
    let defs = schema
        .get("definitions")
        .and_then(|d| d.as_object())
        .ok_or_else(|| anyhow::anyhow!("SAM schema response from {SAM_SCHEMA_URL} is missing 'definitions'"))?;

    let mut count = 0;
    for (def_name, def_val) in defs {
        if !def_name.ends_with("__Resource") {
            continue;
        }
        let Some(props) = def_val.get("properties") else {
            continue;
        };
        let type_name = props.get("Type").and_then(|t| {
            t.get("enum")
                .and_then(|e| e.as_array())
                .and_then(|a| a.first())
                .and_then(|v| v.as_str())
                .or_else(|| t.get("const").and_then(|c| c.as_str()))
        });
        let Some(type_name) = type_name else { continue };
        if !type_name.starts_with("AWS::Serverless::") {
            continue;
        }

        let props_schema = props
            .get("Properties")
            .and_then(|p| p.get("$ref"))
            .and_then(|r| r.as_str())
            .and_then(|r| r.strip_prefix("#/definitions/"))
            .and_then(|name| defs.get(name));
        let Some(props_schema) = props_schema else {
            continue;
        };

        let mut local_defs = Map::new();
        let resolved_props = props_schema.get("properties").cloned().unwrap_or(Value::Object(Map::new()));
        collect_referenced_defs(&resolved_props, defs, &mut local_defs, &mut HashSet::new());

        let mut cfn_schema = serde_json::json!({
            "typeName": type_name,
            "properties": resolved_props,
            "additionalProperties": props_schema.get("additionalProperties").cloned()
                .unwrap_or(Value::Bool(true)),
        });
        if let Some(req) = props_schema.get("required") {
            cfn_schema["required"] = req.clone();
        }
        if !local_defs.is_empty() {
            cfn_schema["definitions"] = Value::Object(local_defs);
        }

        let filename = type_name.replace("::", "-").to_lowercase();
        let out_path = output_dir.join(format!("{}.json", filename));
        fs::write(&out_path, serde_json::to_string_pretty(&cfn_schema)?)?;
        debug!("SAM: {} -> {}", type_name, out_path.file_name().unwrap().to_string_lossy());
        count += 1;
    }
    Ok(count)
}

fn collect_referenced_defs(
    val: &Value,
    all_defs: &Map<String, Value>,
    local_defs: &mut Map<String, Value>,
    visited: &mut HashSet<String>,
) {
    match val {
        Value::Object(map) => {
            if let Some(ref_str) = map.get("$ref").and_then(|r| r.as_str())
                && let Some(name) = ref_str.strip_prefix("#/definitions/")
                && !visited.contains(name)
            {
                visited.insert(name.to_string());
                if let Some(def) = all_defs.get(name) {
                    local_defs.insert(name.to_string(), def.clone());
                    collect_referenced_defs(def, all_defs, local_defs, visited);
                }
            }
            for (_, v) in map {
                collect_referenced_defs(v, all_defs, local_defs, visited);
            }
        }
        Value::Array(arr) => {
            for v in arr {
                collect_referenced_defs(v, all_defs, local_defs, visited);
            }
        }
        _ => {}
    }
}

/// Schema directory path within the upstream output.
pub(crate) fn schema_dir(upstream_dir: &Path) -> PathBuf {
    upstream_dir.join("schemas")
}

/// Per-region provider-map directory within the upstream output.
pub(crate) fn providers_dir(upstream_dir: &Path) -> PathBuf {
    upstream_dir.join("providers")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn release_asset(name: &str, second: u8) -> ReleaseAsset {
        ReleaseAsset {
            name: name.into(),
            id: 10 + u64::from(second),
            state: "uploaded".into(),
            updated_at: format!("2026-12-28T06:11:{second:02}Z"),
            digest: None,
        }
    }

    #[test]
    fn archive_must_precede_published_version() {
        for (zip, version, valid) in [(10, 21, true), (21, 10, false), (21, 21, false)] {
            let release = ProviderRelease {
                assets: vec![release_asset(ARCHIVE_NAME, zip), release_asset(VERSION_NAME, version)],
            };
            match release.schema_assets() {
                Ok((archive, metadata)) => {
                    assert!(valid);
                    assert_eq!(archive.name, ARCHIVE_NAME);
                    assert_eq!(metadata.name, VERSION_NAME);
                }
                Err(e) => {
                    assert!(!valid);
                    assert!(e.is::<TemporarySchemaDownload>());
                }
            }
        }
    }

    #[test]
    fn release_asset_under_replacement_is_retryable() {
        let mut release = ProviderRelease { assets: vec![release_asset(ARCHIVE_NAME, 10)] };
        assert!(release.schema_assets().err().unwrap().is::<TemporarySchemaDownload>());
        let mut version = release_asset(VERSION_NAME, 21);
        version.state = "starter".into();
        release.assets.push(version);
        assert!(release.schema_assets().err().unwrap().is::<TemporarySchemaDownload>());
    }

    #[test]
    fn malformed_release_and_content_mismatch_fail() {
        let mut release =
            ProviderRelease { assets: vec![release_asset(ARCHIVE_NAME, 10), release_asset(VERSION_NAME, 21)] };
        release.assets[0].updated_at = "invalid".into();
        assert!(!release.schema_assets().err().unwrap().is::<TemporarySchemaDownload>());
        release.assets.push(release_asset(ARCHIVE_NAME, 11));
        assert!(release.schema_assets().err().unwrap().to_string().contains("duplicate asset"));
        let mut asset = release_asset(ARCHIVE_NAME, 10);
        asset.digest = Some("sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad".into());
        assert!(asset.verify_digest(b"abc").is_ok());
        assert!(!asset.verify_digest(b"changed").unwrap_err().is::<TemporarySchemaDownload>());
        asset.digest = Some("sha256:xyz".into());
        assert!(asset.verify_digest(b"abc").unwrap_err().to_string().contains("invalid"));
        asset.digest = None;
        assert!(asset.verify_digest(b"abc").unwrap_err().to_string().contains("missing"));
    }

    #[test]
    fn github_permission_errors_are_distinct_from_api_rate_limits() {
        for (status, header, value, body, limited) in [
            (403, "x-ratelimit-remaining", "0", "", true),
            (403, "retry-after", "60", "", true),
            (403, "x-ratelimit-remaining", "42", r#"{"message":"You have exceeded a secondary rate limit."}"#, true),
            (403, "x-ratelimit-remaining", "42", r#"{"message":"Forbidden"}"#, false),
            (404, "x-ratelimit-remaining", "0", "", false),
        ] {
            let mut response = ureq::http::Response::builder()
                .status(status)
                .header(header, value)
                .body(ureq::Body::builder().data(body))
                .unwrap();
            assert_eq!(github_rate_limited(&mut response), limited);
        }
    }

    #[test]
    fn only_provider_asset_404_is_temporary() {
        for (url, temporary) in [(PROVIDER_RELEASE_URL, false), (SAM_SCHEMA_URL, false), (PROVIDER_ASSET_PREFIX, true)]
        {
            assert_eq!(
                schema_download_error(url, ureq::Error::StatusCode(404)).is::<TemporarySchemaDownload>(),
                temporary
            );
        }
    }

    #[test]
    fn temporary_upstream_failures_retain_the_url_and_cause() {
        for error in [
            ureq::Error::StatusCode(429),
            ureq::Error::StatusCode(503),
            ureq::Error::Timeout(ureq::Timeout::Global),
            ureq::Error::HostNotFound,
            ureq::Error::Io(ErrorKind::ConnectionReset.into()),
        ] {
            let cause = error.to_string();
            let reported = schema_download_error(PROVIDER_RELEASE_URL, error);
            assert!(reported.is::<TemporarySchemaDownload>());
            assert!(format!("{reported:#}").contains(&cause));
            assert!(reported.to_string().contains(PROVIDER_RELEASE_URL));
        }
    }

    #[test]
    fn invalid_requests_and_responses_remain_blocking() {
        for error in [
            ureq::Error::StatusCode(403),
            ureq::Error::StatusCode(404),
            ureq::Error::BodyExceedsLimit(1024),
            ureq::Error::Io(ErrorKind::InvalidData.into()),
            ureq::Error::Tls("invalid certificate"),
        ] {
            assert!(!schema_download_error(PROVIDER_RELEASE_URL, error).is::<TemporarySchemaDownload>());
        }
        assert!(!parse_resource_schema_version(b"bad json").unwrap_err().is::<TemporarySchemaDownload>());
    }

    #[test]
    fn resource_schema_version_parses_schema_date() {
        let version = parse_resource_schema_version(br#"{"schema_date":"2026-08-07T18:20:13Z"}"#)
            .expect("version payload should parse");
        assert_eq!(
            version,
            "https://github.com/aws-cloudformation/resource-provider-enhanced-schemas@2026-08-07T18:20:13Z"
        );
    }

    #[test]
    fn resource_schema_version_rejects_missing_date() {
        assert!(parse_resource_schema_version(br#"{}"#).is_err());
    }

    #[test]
    fn resource_schema_version_rejects_blank_date() {
        let error = parse_resource_schema_version(br#"{"schema_date":"  "}"#).expect_err("blank date must fail");
        assert!(error.to_string().contains("blank schema_date"));
    }

    #[test]
    fn resource_schema_version_rejects_malformed_json() {
        let error = parse_resource_schema_version(b"not json").expect_err("malformed JSON must fail");
        assert_eq!(
            error.to_string(),
            "enhanced schema version response is not a valid JSON object with string field schema_date"
        );
    }

    #[test]
    fn resource_schema_version_rejects_invalid_timestamp() {
        let error = parse_resource_schema_version(br#"{"schema_date":"not-a-timestamp"}"#)
            .expect_err("invalid timestamp must fail");
        assert!(error.to_string().contains("invalid schema_date"));
    }
}

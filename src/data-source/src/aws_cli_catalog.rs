//! AWS CLI operation catalog generation for the `sync` maintenance workflow.
//!
//! The catalog derives from AWS CLI botocore service models plus CloudFormation
//! provider handler metadata, and a freshly generated catalog is structurally
//! verified against the compiled schemas. `sync` builds a new `generated/`
//! tree, so the catalog is either regenerated into it as the final `sync` step
//! (when an AWS CLI checkout is supplied) or copied into it byte-for-byte from
//! the existing tree together with its recorded AWS CLI release (when it is
//! not). Either way the new tree ends the sync with a catalog the build script
//! can embed and a manifest that records the AWS CLI release it derives from.

use crate::source_versions::{AWS_CLI_SOURCE, SOURCE_VERSIONS_FILE, SourceVersions};
use crate::write_source_versions;
use log::{info, warn};
use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};

/// Format version the generator emits and the runtime loader accepts.
const AWS_CLI_OPERATION_CATALOG_FORMAT_VERSION: u64 = 1;

/// Catalog file name under `generated/data/`.
pub const AWS_CLI_OPERATION_CATALOG_FILE: &str = "aws_cli_operation_catalog.json";

#[derive(Debug, serde::Deserialize)]
struct AwsCliOperationCatalog {
    format_version: u64,
    adapters: Vec<CatalogAdapter>,
    source: AwsCliOperationCatalogSource,
}

#[derive(Debug, serde::Deserialize)]
struct AwsCliOperationCatalogSource {
    /// Release version of the AWS CLI checkout whose bundled botocore models the catalog derives from.
    aws_cli_version: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
enum CatalogPhase {
    Create,
    Update,
    Delete,
}

/// The part of a catalog adapter that must agree with the compiled schemas.
#[derive(Debug, serde::Deserialize)]
struct CatalogAdapter {
    service: String,
    operation: String,
    phase: CatalogPhase,
    cfn_type: String,
    #[serde(default)]
    mappings: Vec<CatalogMapping>,
}

#[derive(Debug, serde::Deserialize)]
struct CatalogMapping {
    target: String,
}

/// The part of a compiled resource schema the catalog's mappings depend on.
#[derive(Debug, serde::Deserialize)]
struct CompiledPropertySurface {
    #[serde(default)]
    properties: HashMap<String, serde_json::Value>,
    #[serde(default)]
    read_only_properties: BTreeSet<String>,
    #[serde(default)]
    primary_identifier: BTreeSet<String>,
}

/// The existing catalog and its recorded AWS CLI release, carried unchanged
/// across a sync that does not regenerate the catalog.
#[derive(Debug)]
pub struct PreservedAwsCliCatalog {
    catalog_bytes: Vec<u8>,
    aws_cli_version: String,
}

fn catalog_path(generated_dir: &Path) -> PathBuf {
    generated_dir.join("data").join(AWS_CLI_OPERATION_CATALOG_FILE)
}

fn compiled_schemas_path(generated_dir: &Path) -> PathBuf {
    generated_dir.join("schema-validator").join("compiled_schemas.json")
}

fn source_versions_path(generated_dir: &Path) -> PathBuf {
    generated_dir.join("data").join(SOURCE_VERSIONS_FILE)
}

/// Read the existing catalog and the AWS CLI release recorded for it in the
/// existing manifest, so a sync run without an AWS CLI checkout can restore
/// both unchanged. Returns `None` when no catalog has been generated yet.
pub fn preserve_aws_cli_catalog(generated_dir: &Path) -> anyhow::Result<Option<PreservedAwsCliCatalog>> {
    let path = catalog_path(generated_dir);
    if !path.is_file() {
        return Ok(None);
    }
    let catalog_bytes = fs::read(&path)
        .map_err(|error| anyhow::anyhow!("failed to read existing catalog {}: {error}", path.display()))?;
    validate_catalog(&catalog_bytes)
        .map_err(|error| anyhow::anyhow!("existing catalog {} cannot be preserved: {error}", path.display()))?;

    let manifest_path = source_versions_path(generated_dir);
    let aws_cli_version =
        SourceVersions::read(&manifest_path).map_err(anyhow::Error::msg)?.aws_cli_version.ok_or_else(|| {
            anyhow::anyhow!(
                "existing catalog {} cannot be preserved: {} does not record aws_cli_version; pass --aws-cli-root \
                 <DIR> so sync can regenerate the catalog and its provenance",
                path.display(),
                manifest_path.display()
            )
        })?;
    Ok(Some(PreservedAwsCliCatalog { catalog_bytes, aws_cli_version }))
}

/// Write the preserved catalog bytes into `generated_dir/data` and record its
/// AWS CLI release in the manifest the sync wrote there, leaving the catalog
/// and its provenance exactly as they were before the sync.
pub fn restore_aws_cli_catalog(generated_dir: &Path, preserved: PreservedAwsCliCatalog) -> anyhow::Result<()> {
    let path = catalog_path(generated_dir);
    fs::create_dir_all(generated_dir.join("data"))?;
    fs::write(&path, &preserved.catalog_bytes)
        .map_err(|error| anyhow::anyhow!("failed to restore catalog {}: {error}", path.display()))?;
    record_aws_cli_version(generated_dir, preserved.aws_cli_version.clone())?;
    warn!(
        "Restored the existing AWS CLI operation catalog ({}) unchanged; pass --aws-cli-root <DIR> to regenerate it",
        preserved.aws_cli_version
    );
    Ok(())
}

/// Generate the AWS CLI operation catalog into `generated_dir/data`.
///
/// `aws_cli_root` is a local AWS CLI (`aws-cli`) checkout; its `awscli/`
/// directory supplies the bundled botocore service models. Provider schemas are
/// read from `upstream_dir/schemas` and compiled schemas from
/// `generated_dir/schema-validator/compiled_schemas.json`; both must already
/// exist, so this runs as the final `sync` step after `generate_all`.
pub fn generate_aws_cli_catalog(upstream_dir: &Path, generated_dir: &Path, aws_cli_root: &Path) -> anyhow::Result<()> {
    let botocore_root = aws_cli_root.join("awscli");
    let botocore_package = botocore_root.join("botocore").join("__init__.py");
    let provider_schemas = upstream_dir.join("schemas");
    let compiled_schemas = compiled_schemas_path(generated_dir);
    let catalog_path = catalog_path(generated_dir);
    let script_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts").join("generate_aws_cli_catalog.py");

    anyhow::ensure!(script_path.is_file(), "AWS CLI catalog generator not found at {}", script_path.display());
    anyhow::ensure!(aws_cli_root.is_dir(), "AWS CLI checkout not found at {}", aws_cli_root.display());
    anyhow::ensure!(
        botocore_package.is_file(),
        "AWS CLI checkout does not contain botocore at {}",
        botocore_package.display()
    );
    anyhow::ensure!(
        provider_schemas.is_dir(),
        "provider schemas not found at {}; sync must download them before generating the catalog",
        provider_schemas.display()
    );
    anyhow::ensure!(compiled_schemas.is_file(), "compiled schemas not found at {}", compiled_schemas.display());

    info!("Generating AWS CLI operation catalog via {}", script_path.display());
    let status = std::process::Command::new("python3")
        .arg(&script_path)
        .arg("--botocore-root")
        .arg(&botocore_root)
        .arg("--provider-schemas")
        .arg(&provider_schemas)
        .arg("--compiled-schemas")
        .arg(&compiled_schemas)
        .arg("--output")
        .arg(&catalog_path)
        .status()
        .map_err(|error| anyhow::anyhow!("failed to start AWS CLI catalog generator: {error}"))?;
    anyhow::ensure!(status.success(), "AWS CLI catalog generator failed with {status}");

    let catalog_bytes = fs::read(&catalog_path)
        .map_err(|error| anyhow::anyhow!("failed to read generated catalog {}: {error}", catalog_path.display()))?;
    let catalog = validate_catalog(&catalog_bytes)?;
    let invalid = invalid_mappings(&catalog, &compiled_schemas)?;
    anyhow::ensure!(
        invalid.is_empty(),
        "generated AWS CLI operation catalog has {} mapping(s) the compiled schemas reject: {}",
        invalid.len(),
        invalid.join(", ")
    );
    info!("Generated AWS CLI operation catalog with {} adapters at {}", catalog.adapters.len(), catalog_path.display());

    record_aws_cli_version(generated_dir, format!("{AWS_CLI_SOURCE}@{}", catalog.source.aws_cli_version))
}

fn record_aws_cli_version(generated_dir: &Path, aws_cli_version: String) -> anyhow::Result<()> {
    let path = source_versions_path(generated_dir);
    let source_versions = SourceVersions::read(&path)
        .and_then(|versions| versions.with_aws_cli_version(aws_cli_version.clone()))
        .map_err(anyhow::Error::msg)?;
    write_source_versions(&path, source_versions)?;
    info!("Recorded {aws_cli_version} in {}", path.display());
    Ok(())
}

fn validate_catalog(catalog_bytes: &[u8]) -> anyhow::Result<AwsCliOperationCatalog> {
    let catalog: AwsCliOperationCatalog = serde_json::from_slice(catalog_bytes)
        .map_err(|error| anyhow::anyhow!("AWS CLI operation catalog is invalid JSON: {error}"))?;
    anyhow::ensure!(
        catalog.format_version == AWS_CLI_OPERATION_CATALOG_FORMAT_VERSION,
        "AWS CLI operation catalog has format version {}, expected {}",
        catalog.format_version,
        AWS_CLI_OPERATION_CATALOG_FORMAT_VERSION
    );
    anyhow::ensure!(!catalog.adapters.is_empty(), "AWS CLI operation catalog contains no adapters");
    anyhow::ensure!(
        !catalog.source.aws_cli_version.trim().is_empty(),
        "AWS CLI operation catalog does not record the AWS CLI version"
    );
    Ok(catalog)
}

/// Mappings the compiled schemas at `compiled_schemas_path` cannot satisfy,
/// rendered as `service:Operation -> Type.Property (reason)`.
fn invalid_mappings(catalog: &AwsCliOperationCatalog, compiled_schemas_path: &Path) -> anyhow::Result<Vec<String>> {
    let compiled: HashMap<String, CompiledPropertySurface> =
        serde_json::from_slice(&fs::read(compiled_schemas_path).map_err(|error| {
            anyhow::anyhow!("failed to read compiled schemas {}: {error}", compiled_schemas_path.display())
        })?)
        .map_err(|error| {
            anyhow::anyhow!("failed to parse compiled schemas {}: {error}", compiled_schemas_path.display())
        })?;
    Ok(invalid_mappings_against(catalog, &compiled))
}

fn invalid_mappings_against(
    catalog: &AwsCliOperationCatalog,
    compiled: &HashMap<String, CompiledPropertySurface>,
) -> Vec<String> {
    let mut invalid = Vec::new();
    for adapter in &catalog.adapters {
        let Some(schema) = compiled.get(&adapter.cfn_type) else {
            invalid.push(format!("{}:{} -> {} (missing type)", adapter.service, adapter.operation, adapter.cfn_type));
            continue;
        };
        for mapping in &adapter.mappings {
            if let Some(reason) = invalid_target_reason(adapter.phase, &mapping.target, schema) {
                invalid.push(format!(
                    "{}:{} -> {}.{} ({reason})",
                    adapter.service, adapter.operation, adapter.cfn_type, mapping.target
                ));
            }
        }
    }
    invalid
}

fn invalid_target_reason(phase: CatalogPhase, target: &str, schema: &CompiledPropertySurface) -> Option<&'static str> {
    if !schema.properties.contains_key(target) {
        return Some("missing property");
    }
    if schema.read_only_properties.contains(target) {
        return Some("read-only property");
    }
    if phase == CatalogPhase::Update && schema.primary_identifier.contains(target) {
        return Some("primary identifier of an update adapter");
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_DIRECTORY_SEQUENCE: AtomicU64 = AtomicU64::new(0);

    const VALID_CATALOG: &[u8] = br#"{
        "format_version": 1,
        "adapters": [{
            "service": "s3", "operation": "CreateBucket", "cfn_type": "AWS::S3::Bucket", "phase": "create",
            "mappings": [{"source": "Bucket", "target": "BucketName"}]
        }],
        "source": {"aws_cli_version": "2.36.43", "botocore_version": "2.0.0"}
    }"#;
    const UPDATE_CATALOG: &[u8] = br#"{
        "format_version": 1,
        "adapters": [{
            "service": "s3", "operation": "PutBucketTagging", "cfn_type": "AWS::S3::Bucket", "phase": "update",
            "mappings": [{"source": "Bucket", "target": "BucketName"}]
        }],
        "source": {"aws_cli_version": "2.36.43"}
    }"#;
    const EXISTING_MANIFEST: &[u8] = br#"{
  "cfn_lint_version": "https://github.com/aws-cloudformation/cfn-lint@1.54.0",
  "resource_schema_version": "https://github.com/aws-cloudformation/resource-provider-enhanced-schemas@2026-08-07T18:20:13Z",
  "aws_cli_version": "https://github.com/aws/aws-cli@2.36.43"
}
"#;
    const REFRESHED_SYNC_MANIFEST: &[u8] = br#"{
  "cfn_lint_version": "https://github.com/aws-cloudformation/cfn-lint@1.61.0",
  "resource_schema_version": "https://github.com/aws-cloudformation/resource-provider-enhanced-schemas@2026-12-01T18:13:08Z"
}
"#;

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new(label: &str) -> Self {
            let sequence = TEST_DIRECTORY_SEQUENCE.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!("aws-cli-catalog-{label}-{}-{sequence}", std::process::id()));
            fs::create_dir_all(path.join("data")).expect("test directory is writable");
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }

        fn write_data_file(&self, file_name: &str, contents: &[u8]) {
            fs::write(self.0.join("data").join(file_name), contents).expect("test file is writable");
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn compiled(properties: &[&str], read_only: &[&str], primary: &[&str]) -> HashMap<String, CompiledPropertySurface> {
        HashMap::from([(
            "AWS::S3::Bucket".to_string(),
            CompiledPropertySurface {
                properties: properties.iter().map(|name| (name.to_string(), serde_json::json!({}))).collect(),
                read_only_properties: read_only.iter().map(|name| name.to_string()).collect(),
                primary_identifier: primary.iter().map(|name| name.to_string()).collect(),
            },
        )])
    }

    #[test]
    fn current_catalog_format_with_adapters_is_valid() {
        let catalog = validate_catalog(VALID_CATALOG).expect("catalog should be valid");
        assert_eq!(1, catalog.adapters.len());
        assert_eq!("2.36.43", catalog.source.aws_cli_version);
    }

    #[test]
    fn unsupported_catalog_format_is_rejected() {
        let catalog = br#"{"format_version":2,"adapters":[{"service":"s3","operation":"CreateBucket","phase":"create","cfn_type":"AWS::S3::Bucket"}],"source":{"aws_cli_version":"2.36.43"}}"#;
        let error = validate_catalog(catalog).expect_err("unsupported format must fail");
        assert!(error.to_string().contains("format version 2, expected 1"));
    }

    #[test]
    fn catalog_without_adapters_is_rejected() {
        let catalog = br#"{"format_version":1,"adapters":[],"source":{"aws_cli_version":"2.36.43"}}"#;
        let error = validate_catalog(catalog).expect_err("empty adapters must fail");
        assert!(error.to_string().contains("contains no adapters"));
    }

    #[test]
    fn catalog_without_aws_cli_version_is_rejected() {
        let catalog = br#"{"format_version":1,"adapters":[{"service":"s3","operation":"CreateBucket","phase":"create","cfn_type":"AWS::S3::Bucket"}],"source":{"aws_cli_version":" "}}"#;
        let error = validate_catalog(catalog).expect_err("blank version must fail");
        assert!(error.to_string().contains("does not record the AWS CLI version"));
        let catalog = br#"{"format_version":1,"adapters":[{"service":"s3","operation":"CreateBucket","phase":"create","cfn_type":"AWS::S3::Bucket"}],"source":{}}"#;
        assert!(validate_catalog(catalog).is_err(), "missing version must fail");
    }

    #[test]
    fn catalog_agreeing_with_compiled_schemas_has_no_invalid_mappings() {
        let catalog = validate_catalog(VALID_CATALOG).expect("catalog should be valid");
        assert!(invalid_mappings_against(&catalog, &compiled(&["BucketName"], &[], &["BucketName"])).is_empty());
    }

    #[test]
    fn mapping_onto_removed_or_read_only_property_is_invalid() {
        let catalog = validate_catalog(VALID_CATALOG).expect("catalog should be valid");
        assert_eq!(
            invalid_mappings_against(&catalog, &compiled(&["Arn"], &[], &[])),
            vec!["s3:CreateBucket -> AWS::S3::Bucket.BucketName (missing property)"]
        );
        assert_eq!(
            invalid_mappings_against(&catalog, &compiled(&["BucketName"], &["BucketName"], &[])),
            vec!["s3:CreateBucket -> AWS::S3::Bucket.BucketName (read-only property)"]
        );
    }

    #[test]
    fn update_mapping_onto_primary_identifier_is_invalid() {
        let catalog = validate_catalog(UPDATE_CATALOG).expect("catalog should be valid");
        assert_eq!(
            invalid_mappings_against(&catalog, &compiled(&["BucketName"], &[], &["BucketName"])),
            vec!["s3:PutBucketTagging -> AWS::S3::Bucket.BucketName (primary identifier of an update adapter)"]
        );
    }

    #[test]
    fn mapping_onto_removed_type_is_invalid() {
        let catalog = validate_catalog(VALID_CATALOG).expect("catalog should be valid");
        assert_eq!(
            invalid_mappings_against(&catalog, &HashMap::new()),
            vec!["s3:CreateBucket -> AWS::S3::Bucket (missing type)"]
        );
    }

    #[test]
    fn preserving_a_missing_catalog_yields_none() {
        let generated = TestDirectory::new("preserve-missing");
        assert!(preserve_aws_cli_catalog(generated.path()).expect("missing catalog is not an error").is_none());
    }

    #[test]
    fn preserved_catalog_carries_exact_bytes_and_recorded_aws_cli_version() {
        let generated = TestDirectory::new("preserve-some");
        generated.write_data_file(AWS_CLI_OPERATION_CATALOG_FILE, VALID_CATALOG);
        generated.write_data_file(SOURCE_VERSIONS_FILE, EXISTING_MANIFEST);

        let preserved = preserve_aws_cli_catalog(generated.path()).expect("valid catalog preserves").expect("exists");

        assert_eq!(preserved.catalog_bytes, VALID_CATALOG);
        assert_eq!(preserved.aws_cli_version, format!("{AWS_CLI_SOURCE}@2.36.43"));
    }

    #[test]
    fn preserving_a_catalog_whose_manifest_lacks_aws_cli_version_fails_clearly() {
        let generated = TestDirectory::new("preserve-no-provenance");
        generated.write_data_file(AWS_CLI_OPERATION_CATALOG_FILE, VALID_CATALOG);
        generated.write_data_file(SOURCE_VERSIONS_FILE, REFRESHED_SYNC_MANIFEST);

        let error = preserve_aws_cli_catalog(generated.path()).expect_err("manifest without provenance must fail");

        assert!(error.to_string().contains("does not record aws_cli_version"));
        assert!(error.to_string().contains("--aws-cli-root"));
    }

    #[test]
    fn preserving_an_invalid_catalog_fails_clearly() {
        let generated = TestDirectory::new("preserve-invalid");
        generated.write_data_file(AWS_CLI_OPERATION_CATALOG_FILE, b"not-json\n");
        generated.write_data_file(SOURCE_VERSIONS_FILE, EXISTING_MANIFEST);

        let error = preserve_aws_cli_catalog(generated.path()).expect_err("invalid catalog must fail");

        assert!(error.to_string().contains("cannot be preserved"));
    }

    #[test]
    fn restore_writes_exact_catalog_bytes_and_recorded_version_into_refreshed_manifest() {
        let existing = TestDirectory::new("restore-existing");
        existing.write_data_file(AWS_CLI_OPERATION_CATALOG_FILE, VALID_CATALOG);
        existing.write_data_file(SOURCE_VERSIONS_FILE, EXISTING_MANIFEST);
        let staged = TestDirectory::new("restore-staged");
        staged.write_data_file(SOURCE_VERSIONS_FILE, REFRESHED_SYNC_MANIFEST);
        let preserved = preserve_aws_cli_catalog(existing.path()).expect("valid catalog preserves").expect("exists");

        restore_aws_cli_catalog(staged.path(), preserved).expect("restore succeeds");

        assert_eq!(fs::read(catalog_path(staged.path())).expect("restored catalog is readable"), VALID_CATALOG);
        let manifest = SourceVersions::read(&source_versions_path(staged.path())).expect("manifest is valid");
        assert_eq!(manifest.aws_cli_version.as_deref(), Some("https://github.com/aws/aws-cli@2.36.43"));
        assert_eq!(manifest.cfn_lint_version, "https://github.com/aws-cloudformation/cfn-lint@1.61.0");
        assert_eq!(
            manifest.resource_schema_version,
            "https://github.com/aws-cloudformation/resource-provider-enhanced-schemas@2026-12-01T18:13:08Z"
        );
    }
}

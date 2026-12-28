//! AWS CLI operation catalog generation for the `sync` maintenance workflow.
//!
//! The catalog derives from AWS CLI botocore service models plus CloudFormation
//! provider handler metadata, and it is structurally verified against the
//! compiled schemas. `sync` clears `generated/data/` before refreshing every
//! upstream source, so the catalog is either regenerated as the final `sync`
//! step (when an AWS CLI checkout is supplied) or carried across the sync
//! unchanged and re-verified against the freshly compiled schemas (when it is
//! not). Either way `generated/data/` ends the sync with a catalog the build
//! script can embed and a manifest that records the AWS CLI release it derives
//! from.

use crate::checkout::{
    PYTHON_ENVIRONMENT_GUIDANCE, SourceCheckoutMode, SourceCheckoutProvenance, SourceCheckoutRequest,
    read_python_version_assignment, resolve_source_checkout,
};
use crate::source_versions::{AWS_CLI_SOURCE, SOURCE_VERSIONS_FILE, SourceVersions};
use crate::write_source_versions;
use log::{info, warn};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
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
    #[serde(default)]
    compiled_schemas_sha256: Option<String>,
    #[serde(default)]
    verified_mapping_schemas_sha256: Option<String>,
}

/// The part of a catalog adapter that must agree with the compiled schemas.
#[derive(Debug, serde::Deserialize)]
struct CatalogAdapter {
    service: String,
    operation: String,
    #[serde(default)]
    phase: String,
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
    #[serde(default)]
    definitions: HashMap<String, Value>,
}

/// A committed catalog carried across a sync that does not regenerate it.
#[derive(Debug)]
pub struct PreservedAwsCliCatalog {
    catalog: Vec<u8>,
    mapping_schemas_sha256: String,
    aws_cli_version: String,
}

impl PreservedAwsCliCatalog {
    pub fn is_exact_release(&self) -> bool {
        self.aws_cli_version
            .strip_prefix(&format!("{AWS_CLI_SOURCE}@"))
            .is_some_and(crate::checkout::is_production_release)
    }
}

fn catalog_path(generated_dir: &Path) -> PathBuf {
    generated_dir.join("data").join(AWS_CLI_OPERATION_CATALOG_FILE)
}

fn compiled_schemas_path(generated_dir: &Path) -> PathBuf {
    generated_dir.join("schema-validator").join("compiled_schemas.json")
}

fn extract_aws_cli_release(aws_cli_root: &Path) -> anyhow::Result<String> {
    read_python_version_assignment(&aws_cli_root.join("awscli/__init__.py"), "__version__", "AWS CLI")
}

fn verify_aws_cli_environment(aws_cli_root: &Path) -> anyhow::Result<()> {
    let botocore_root = aws_cli_root.join("awscli");
    let botocore_package = botocore_root.join("botocore/__init__.py");
    anyhow::ensure!(
        botocore_package.is_file(),
        "AWS CLI checkout does not contain bundled botocore at {}",
        botocore_package.display()
    );
    let expected_package = fs::canonicalize(&botocore_package)
        .map_err(|error| anyhow::anyhow!("failed to resolve {}: {error}", botocore_package.display()))?;
    let output = std::process::Command::new("python3")
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .arg("-c")
        .arg(
            "import pathlib, sys; sys.path.insert(0, sys.argv[1]); import botocore, botocore.session; print(pathlib.Path(botocore.__file__).resolve())",
        )
        .arg(&botocore_root)
        .output()
        .map_err(|error| {
            anyhow::anyhow!(
                "failed to start python3 for AWS CLI checkout {}: {error}. {PYTHON_ENVIRONMENT_GUIDANCE}",
                aws_cli_root.display()
            )
        })?;
    if !output.status.success() {
        anyhow::bail!(
            "failed to import AWS CLI botocore from checkout {} with python3 ({}):\n{}\n{}",
            aws_cli_root.display(),
            output.status,
            String::from_utf8_lossy(&output.stderr),
            PYTHON_ENVIRONMENT_GUIDANCE
        );
    }
    let imported_package = std::str::from_utf8(&output.stdout)?.trim();
    let imported_path = fs::canonicalize(imported_package)
        .map_err(|error| anyhow::anyhow!("failed to resolve imported botocore package {imported_package}: {error}"))?;
    anyhow::ensure!(
        imported_path == expected_package,
        "python3 imported botocore from {imported_package}, expected {}",
        expected_package.display()
    );
    Ok(())
}

pub fn resolve_aws_cli_checkout(
    aws_cli_root: &Path,
    mode: SourceCheckoutMode,
) -> anyhow::Result<SourceCheckoutProvenance> {
    let canonical_root = fs::canonicalize(aws_cli_root)?;
    let aws_cli_root = canonical_root.as_path();
    let release = extract_aws_cli_release(aws_cli_root)?;
    let provenance = resolve_source_checkout(
        SourceCheckoutRequest {
            checkout_root: aws_cli_root,
            release: &release,
            source_url: AWS_CLI_SOURCE,
            display_name: "AWS CLI",
        },
        mode,
    )?;
    verify_aws_cli_environment(aws_cli_root)?;
    info!("Resolved AWS CLI checkout provenance {}", provenance.recorded_source());
    Ok(provenance)
}

#[deprecated(note = "use resolve_aws_cli_checkout with an explicit SourceCheckoutMode")]
pub fn verify_aws_cli_checkout(aws_cli_root: &Path) -> anyhow::Result<String> {
    resolve_aws_cli_checkout(aws_cli_root, SourceCheckoutMode::Pinned)
        .map(|provenance| provenance.recorded_source().to_string())
}

/// Read the committed catalog and its recorded AWS CLI release before `sync`
/// clears `generated/data/`, so a sync run without an AWS CLI checkout can
/// restore it afterwards. Returns `None` when no catalog has been generated yet.
pub fn preserve_aws_cli_catalog(generated_dir: &Path) -> anyhow::Result<Option<PreservedAwsCliCatalog>> {
    let path = catalog_path(generated_dir);
    if !path.is_file() {
        return Ok(None);
    }
    let catalog_bytes = fs::read(&path)
        .map_err(|error| anyhow::anyhow!("failed to read committed catalog {}: {error}", path.display()))?;
    let catalog = validate_catalog(&catalog_bytes)
        .map_err(|error| anyhow::anyhow!("committed catalog {} cannot be preserved: {error}", path.display()))?;
    let source_versions_path = generated_dir.join("data").join(SOURCE_VERSIONS_FILE);
    let source_versions = SourceVersions::read(&source_versions_path).map_err(anyhow::Error::msg)?;
    let aws_cli_version = source_versions
        .aws_cli_version
        .ok_or_else(|| anyhow::anyhow!("{} does not record aws_cli_version", source_versions_path.display()))?;
    let catalog_release = format!("{AWS_CLI_SOURCE}@{}", catalog.source.aws_cli_version);
    anyhow::ensure!(
        aws_cli_version == catalog_release
            || aws_cli_version.strip_prefix(&format!("{catalog_release}+git.")).is_some_and(|revision| {
                let sha = revision.strip_suffix(".dirty").unwrap_or(revision);
                matches!(sha.len(), 40 | 64) && sha.bytes().all(|byte| byte.is_ascii_hexdigit())
            }),
        "committed catalog reports {catalog_release}, but {} records {aws_cli_version}",
        source_versions_path.display()
    );
    let mapping_schemas_sha256 = match &catalog.source.verified_mapping_schemas_sha256 {
        Some(digest) => digest.clone(),
        None => {
            let path = compiled_schemas_path(generated_dir);
            let compiled = fs::read(&path).map_err(|error| {
                anyhow::anyhow!(
                    "cannot verify the preserved AWS CLI catalog against {}: {error}; rerun sync with --aws-cli-root <DIR>",
                    path.display()
                )
            })?;
            anyhow::ensure!(
                catalog.source.compiled_schemas_sha256.as_deref() == Some(&sha256_hex(&compiled)),
                "cannot verify the schema inputs of the preserved AWS CLI catalog; rerun sync with --aws-cli-root <DIR>"
            );
            mapping_schemas_digest(&catalog, &serde_json::from_slice(&compiled)?)?
        }
    };
    Ok(Some(PreservedAwsCliCatalog { catalog: catalog_bytes, mapping_schemas_sha256, aws_cli_version }))
}

/// Write a preserved catalog back into `generated_dir/data` after a sync,
/// verify it against the freshly compiled schemas, and record its AWS CLI
/// release in the sync-written manifest.
///
/// API parameter domains depend on the constraints of each mapped property,
/// including its referenced definitions. Only the AWS CLI checkout can rederive
/// those domains when the corresponding compiled schemas change.
pub fn restore_aws_cli_catalog(generated_dir: &Path, preserved: PreservedAwsCliCatalog) -> anyhow::Result<()> {
    let path = catalog_path(generated_dir);
    let catalog = validate_catalog(&preserved.catalog)?;
    let compiled_bytes = fs::read(compiled_schemas_path(generated_dir))?;
    let compiled = serde_json::from_slice(&compiled_bytes)?;
    let stale = stale_mappings_against(&catalog, &compiled);
    anyhow::ensure!(
        stale.is_empty(),
        "the preserved AWS CLI operation catalog no longer agrees with the refreshed compiled schemas \
         ({} mapping(s), e.g. {}); rerun sync with --aws-cli-root <DIR> to regenerate it",
        stale.len(),
        stale.iter().take(3).cloned().collect::<Vec<_>>().join(", ")
    );
    anyhow::ensure!(
        preserved.mapping_schemas_sha256 == mapping_schemas_digest(&catalog, &compiled)?,
        "a mapped AWS CLI property or its referenced definition changed; rerun sync with --aws-cli-root <DIR> to verify its parameter domain"
    );
    let mut catalog_bytes = preserved.catalog;
    if catalog.source.verified_mapping_schemas_sha256.is_none()
        && catalog.source.compiled_schemas_sha256.as_deref() != Some(&sha256_hex(&compiled_bytes))
    {
        // Retain the original source hashes. Future restores can verify these mappings
        // even after their original compiled schema set is no longer in the workspace.
        let mut document: Value = serde_json::from_slice(&catalog_bytes)?;
        document["source"]["verified_mapping_schemas_sha256"] = Value::String(preserved.mapping_schemas_sha256);
        catalog_bytes.clear();
        let formatter = serde_json::ser::PrettyFormatter::with_indent(b" ");
        document.serialize(&mut serde_json::Serializer::with_formatter(&mut catalog_bytes, formatter))?;
        catalog_bytes.push(b'\n');
    }
    fs::create_dir_all(generated_dir.join("data"))?;
    fs::write(&path, &catalog_bytes)
        .map_err(|error| anyhow::anyhow!("failed to restore catalog {}: {error}", path.display()))?;
    record_aws_cli_version(generated_dir, preserved.aws_cli_version.clone())?;
    warn!(
        "Restored the previous AWS CLI operation catalog ({}) without regenerating it; pass --aws-cli-root <DIR> \
         to derive it from the refreshed schemas",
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
    let provenance = resolve_aws_cli_checkout(aws_cli_root, SourceCheckoutMode::Manual)?;
    generate_aws_cli_catalog_with_provenance(upstream_dir, generated_dir, aws_cli_root, &provenance)
}

pub fn generate_aws_cli_catalog_with_provenance(
    upstream_dir: &Path,
    generated_dir: &Path,
    aws_cli_root: &Path,
    provenance: &SourceCheckoutProvenance,
) -> anyhow::Result<()> {
    provenance.verify_checkout_root(aws_cli_root)?;
    let aws_cli_root = provenance.root();
    let botocore_root = aws_cli_root.join("awscli");
    let botocore_package = botocore_root.join("botocore").join("__init__.py");
    let provider_schemas = upstream_dir.join("schemas");
    let compiled_schemas = compiled_schemas_path(generated_dir);
    let catalog_path = catalog_path(generated_dir);
    let script_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts").join("generate_aws_cli_catalog.py");

    anyhow::ensure!(script_path.is_file(), "AWS CLI catalog generator not found at {}", script_path.display());
    anyhow::ensure!(aws_cli_root.is_dir(), "AWS CLI checkout not found at {}", aws_cli_root.display());
    let verified_release = provenance.release();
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
        .env("PYTHONDONTWRITEBYTECODE", "1")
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
        .map_err(|error| {
            anyhow::anyhow!("failed to start AWS CLI catalog generator: {error}. {PYTHON_ENVIRONMENT_GUIDANCE}")
        })?;
    anyhow::ensure!(status.success(), "AWS CLI catalog generator failed with {status}");

    let catalog_bytes = fs::read(&catalog_path)
        .map_err(|error| anyhow::anyhow!("failed to read generated catalog {}: {error}", catalog_path.display()))?;
    let catalog = validate_catalog(&catalog_bytes)?;
    anyhow::ensure!(
        catalog.source.aws_cli_version == verified_release,
        "AWS CLI catalog reported version '{}' but verified checkout release is '{}'",
        catalog.source.aws_cli_version,
        verified_release
    );
    let stale = stale_mappings(&catalog_bytes, &compiled_schemas)?;
    anyhow::ensure!(
        stale.is_empty(),
        "generated AWS CLI operation catalog maps properties absent from the compiled schemas: {}",
        stale.join(", ")
    );
    info!("Generated AWS CLI operation catalog with {} adapters at {}", catalog.adapters.len(), catalog_path.display());

    provenance.verify_unchanged()?;
    record_aws_cli_version(generated_dir, provenance.release_source().to_string())
}

fn record_aws_cli_version(generated_dir: &Path, aws_cli_version: String) -> anyhow::Result<()> {
    let source_versions_path = generated_dir.join("data").join(SOURCE_VERSIONS_FILE);
    let source_versions = SourceVersions::read(&source_versions_path)
        .and_then(|versions| versions.with_aws_cli_version(aws_cli_version.clone()))
        .map_err(anyhow::Error::msg)?;
    write_source_versions(&source_versions_path, source_versions)?;
    info!("Recorded {aws_cli_version} in {}", source_versions_path.display());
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

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|byte| format!("{byte:02x}")).collect()
}

/// A mapping's API domain depends on the target property and every compiled
/// definition reachable from it. Unrelated properties can change independently.
fn mapping_schemas_digest(
    catalog: &AwsCliOperationCatalog,
    compiled: &HashMap<String, CompiledPropertySurface>,
) -> anyhow::Result<String> {
    let mut inputs = BTreeMap::new();
    for adapter in &catalog.adapters {
        let schema = compiled
            .get(&adapter.cfn_type)
            .ok_or_else(|| anyhow::anyhow!("AWS CLI catalog references missing type {}", adapter.cfn_type))?;
        let (properties, definitions) =
            inputs.entry(&adapter.cfn_type).or_insert_with(|| (BTreeMap::new(), BTreeMap::new()));
        for mapping in &adapter.mappings {
            let Some(property) = schema.properties.get(&mapping.target) else {
                anyhow::bail!("AWS CLI catalog references missing {}.{}", adapter.cfn_type, mapping.target);
            };
            if properties.insert(&mapping.target, property).is_some() {
                continue;
            }
            let mut pending = vec![property];
            while let Some(node) = pending.pop() {
                if let Some(members) = node.as_object() {
                    if let Some(reference) = members.get("ref_name").and_then(Value::as_str) {
                        let definition = schema
                            .definitions
                            .get(reference)
                            .ok_or_else(|| anyhow::anyhow!("missing {} definition {reference}", adapter.cfn_type))?;
                        if definitions.insert(reference, definition).is_none() {
                            pending.push(definition);
                        }
                    }
                    pending.extend(members.values());
                } else if let Some(items) = node.as_array() {
                    pending.extend(items);
                }
            }
        }
    }
    let mut canonical = serde_json::to_value(inputs)?;
    canonical.sort_all_objects();
    Ok(sha256_hex(&serde_json::to_vec(&canonical)?))
}

/// Mappings whose CloudFormation type or target property is missing from, or
/// read-only in, the compiled schemas at `compiled_schemas_path`, rendered as
/// `service:Operation -> Type.Property`.
fn stale_mappings(catalog_bytes: &[u8], compiled_schemas_path: &Path) -> anyhow::Result<Vec<String>> {
    let catalog = validate_catalog(catalog_bytes)?;
    let compiled: HashMap<String, CompiledPropertySurface> =
        serde_json::from_slice(&fs::read(compiled_schemas_path).map_err(|error| {
            anyhow::anyhow!("failed to read compiled schemas {}: {error}", compiled_schemas_path.display())
        })?)
        .map_err(|error| {
            anyhow::anyhow!("failed to parse compiled schemas {}: {error}", compiled_schemas_path.display())
        })?;
    Ok(stale_mappings_against(&catalog, &compiled))
}

fn stale_mappings_against(
    catalog: &AwsCliOperationCatalog,
    compiled: &HashMap<String, CompiledPropertySurface>,
) -> Vec<String> {
    let mut stale = Vec::new();
    for adapter in &catalog.adapters {
        let Some(schema) = compiled.get(&adapter.cfn_type) else {
            stale.push(format!("{}:{} -> {}", adapter.service, adapter.operation, adapter.cfn_type));
            continue;
        };
        for mapping in &adapter.mappings {
            if !schema.properties.contains_key(&mapping.target)
                || schema.read_only_properties.contains(&mapping.target)
                || (adapter.phase == "update" && schema.primary_identifier.contains(&mapping.target))
            {
                stale.push(format!(
                    "{}:{} -> {}.{}",
                    adapter.service, adapter.operation, adapter.cfn_type, mapping.target
                ));
            }
        }
    }
    stale
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID_CATALOG: &[u8] = br#"{
        "format_version": 1,
        "adapters": [{
            "service": "s3", "operation": "CreateBucket", "cfn_type": "AWS::S3::Bucket", "phase": "create",
            "mappings": [{"source": "Bucket", "target": "BucketName"}]
        }],
        "source": {"aws_cli_version": "2.36.43"}
    }"#;

    fn compiled(properties: &[&str], read_only: &[&str]) -> HashMap<String, CompiledPropertySurface> {
        HashMap::from([(
            "AWS::S3::Bucket".to_string(),
            CompiledPropertySurface {
                properties: properties.iter().map(|name| (name.to_string(), serde_json::json!({}))).collect(),
                read_only_properties: read_only.iter().map(|name| name.to_string()).collect(),
                primary_identifier: BTreeSet::new(),
                definitions: HashMap::new(),
            },
        )])
    }

    #[test]
    fn aws_cli_release_is_read_from_checkout_package() {
        let directory = std::env::temp_dir().join(format!("aws-cli-release-{}", std::process::id()));
        fs::create_dir_all(directory.join("awscli")).expect("temp package directory is writable");
        fs::write(directory.join("awscli/__init__.py"), "__version__ = '2.44.0'\n").expect("version file is writable");

        assert_eq!(extract_aws_cli_release(&directory).unwrap(), "2.44.0");

        fs::remove_dir_all(directory).expect("temp package directory is removable");
    }

    fn write_source_manifest(directory: &Path) {
        let manifest = serde_json::json!({
            "cfn_lint_version": "https://github.com/aws-cloudformation/cfn-lint@1.54.0",
            "resource_schema_version": "https://github.com/aws-cloudformation/resource-provider-enhanced-schemas@2026-08-07T18:20:13Z",
            "aws_cli_version": "https://github.com/aws/aws-cli@2.36.43"
        });
        fs::write(directory.join("data").join(SOURCE_VERSIONS_FILE), serde_json::to_vec_pretty(&manifest).unwrap())
            .unwrap();
    }

    #[test]
    fn aws_cli_import_error_explains_how_to_prepare_the_shared_environment() {
        let checkout = std::env::temp_dir().join(format!("aws-cli-import-error-{}", std::process::id()));
        let botocore_package = checkout.join("awscli/botocore");
        let _ = fs::remove_dir_all(&checkout);
        fs::create_dir_all(&botocore_package).unwrap();
        fs::write(botocore_package.join("__init__.py"), "").unwrap();
        fs::write(botocore_package.join("session.py"), "import dependency_that_is_not_installed\n").unwrap();

        let error = verify_aws_cli_environment(&checkout).expect_err("missing dependencies must reject the checkout");
        let message = error.to_string();

        assert!(
            message.contains("python3 -m pip install <cfn-lint-root> [<aws-cli-root>]"),
            "error must give the combined environment command: {message}"
        );
        assert!(message.contains(&checkout.display().to_string()), "error must identify the checkout: {message}");
        fs::remove_dir_all(checkout).unwrap();
    }

    #[test]
    fn aws_cli_environment_rejects_missing_bundled_botocore() {
        let checkout = std::env::temp_dir().join(format!("aws-cli-missing-botocore-{}", std::process::id()));
        let _ = fs::remove_dir_all(&checkout);
        fs::create_dir_all(checkout.join("awscli")).unwrap();

        let error = verify_aws_cli_environment(&checkout).expect_err("missing bundled botocore must fail");

        assert!(error.to_string().contains("does not contain bundled botocore"), "{error}");
        fs::remove_dir_all(checkout).unwrap();
    }

    #[test]
    fn current_catalog_format_with_adapters_is_valid() {
        let catalog = validate_catalog(VALID_CATALOG).expect("catalog should be valid");
        assert_eq!(1, catalog.adapters.len());
        assert_eq!("2.36.43", catalog.source.aws_cli_version);
    }

    #[test]
    fn unsupported_catalog_format_is_rejected() {
        let catalog = br#"{"format_version":2,"adapters":[{"service":"s3","operation":"CreateBucket","cfn_type":"AWS::S3::Bucket"}],"source":{"aws_cli_version":"2.36.43"}}"#;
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
        let catalog = br#"{"format_version":1,"adapters":[{"service":"s3","operation":"CreateBucket","cfn_type":"AWS::S3::Bucket"}],"source":{"aws_cli_version":" "}}"#;
        let error = validate_catalog(catalog).expect_err("blank version must fail");
        assert!(error.to_string().contains("does not record the AWS CLI version"));
        let catalog = br#"{"format_version":1,"adapters":[{"service":"s3","operation":"CreateBucket","cfn_type":"AWS::S3::Bucket"}],"source":{}}"#;
        assert!(validate_catalog(catalog).is_err(), "missing version must fail");
    }

    #[test]
    fn catalog_agreeing_with_compiled_schemas_has_no_stale_mappings() {
        let catalog = validate_catalog(VALID_CATALOG).expect("catalog should be valid");
        assert!(stale_mappings_against(&catalog, &compiled(&["BucketName"], &[])).is_empty());
    }

    #[test]
    fn mapping_onto_removed_or_read_only_property_is_stale() {
        let catalog = validate_catalog(VALID_CATALOG).expect("catalog should be valid");
        assert_eq!(
            stale_mappings_against(&catalog, &compiled(&["Arn"], &[])),
            vec!["s3:CreateBucket -> AWS::S3::Bucket.BucketName"]
        );
        assert_eq!(
            stale_mappings_against(&catalog, &compiled(&["BucketName"], &["BucketName"])),
            vec!["s3:CreateBucket -> AWS::S3::Bucket.BucketName"]
        );
    }

    #[test]
    fn mapping_onto_removed_type_is_stale() {
        let catalog = validate_catalog(VALID_CATALOG).expect("catalog should be valid");
        assert_eq!(stale_mappings_against(&catalog, &HashMap::new()), vec!["s3:CreateBucket -> AWS::S3::Bucket"]);
    }

    #[test]
    fn update_mapping_cannot_target_a_primary_identifier() {
        let mut catalog = validate_catalog(VALID_CATALOG).unwrap();
        let mut schemas = compiled(&["BucketName"], &[]);
        schemas.get_mut("AWS::S3::Bucket").unwrap().primary_identifier.insert("BucketName".into());
        assert!(stale_mappings_against(&catalog, &schemas).is_empty());

        catalog.adapters[0].phase = "update".into();
        assert_eq!(stale_mappings_against(&catalog, &schemas), ["s3:CreateBucket -> AWS::S3::Bucket.BucketName"]);
    }

    #[test]
    fn preserving_a_missing_catalog_yields_none() {
        let dir = std::env::temp_dir().join(format!("aws-cli-catalog-preserve-{}", std::process::id()));
        fs::create_dir_all(dir.join("data")).expect("temp dir is writable");
        assert!(preserve_aws_cli_catalog(&dir).expect("missing catalog is not an error").is_none());
        fs::remove_dir_all(&dir).expect("temp dir is removable");
    }

    #[test]
    fn preserved_catalog_requires_matching_manifest_release() {
        let dir = std::env::temp_dir().join(format!("aws-cli-catalog-preserve-release-{}", std::process::id()));
        fs::create_dir_all(dir.join("data")).unwrap();
        fs::write(dir.join("data").join(AWS_CLI_OPERATION_CATALOG_FILE), VALID_CATALOG).unwrap();
        fs::write(
            dir.join("data").join(SOURCE_VERSIONS_FILE),
            r#"{"cfn_lint_version":"https://github.com/aws-cloudformation/cfn-lint@1.54.0","resource_schema_version":"https://github.com/aws-cloudformation/resource-provider-enhanced-schemas@2026-08-07T18:20:13Z"}"#,
        )
        .unwrap();

        let missing = preserve_aws_cli_catalog(&dir).expect_err("missing AWS release must fail");
        assert!(missing.to_string().contains("does not record aws_cli_version"), "{missing}");

        write_source_manifest(&dir);
        let manifest_path = dir.join("data").join(SOURCE_VERSIONS_FILE);
        let mut manifest: serde_json::Value = serde_json::from_slice(&fs::read(&manifest_path).unwrap()).unwrap();
        manifest["aws_cli_version"] = serde_json::json!("https://github.com/aws/aws-cli@2.99.0");
        fs::write(&manifest_path, serde_json::to_vec(&manifest).unwrap()).unwrap();
        let mismatch = preserve_aws_cli_catalog(&dir).expect_err("mismatched AWS release must fail");
        assert!(mismatch.to_string().contains("catalog reports"), "{mismatch}");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn preserved_catalog_requires_unchanged_mapped_constraints_across_refreshes() {
        let dir = std::env::temp_dir().join(format!("aws-cli-catalog-preserve-some-{}", std::process::id()));
        fs::create_dir_all(dir.join("data")).expect("temp dir is writable");
        let original = serde_json::json!({
            "AWS::S3::Bucket": {
                "properties":{"BucketName":{"ref_name":"Name"}},
                "definitions":{"Name":{"ref_name":"StringValue"},"StringValue":{"type":"string","min_length":3}}
            }
        });
        fs::create_dir_all(dir.join("schema-validator")).unwrap();
        let compiled_path = compiled_schemas_path(&dir);
        let original_bytes = serde_json::to_vec(&original).unwrap();
        fs::write(&compiled_path, &original_bytes).unwrap();
        let mut catalog: Value = serde_json::from_slice(VALID_CATALOG).unwrap();
        catalog["source"]["compiled_schemas_sha256"] = serde_json::json!(sha256_hex(&original_bytes));
        let catalog_bytes = serde_json::to_vec(&catalog).unwrap();
        fs::write(catalog_path(&dir), &catalog_bytes).unwrap();
        write_source_manifest(&dir);

        let preserved = preserve_aws_cli_catalog(&dir).unwrap().unwrap();

        assert_eq!(preserved.catalog, catalog_bytes);
        assert_eq!(preserved.aws_cli_version, format!("{AWS_CLI_SOURCE}@2.36.43"));

        restore_aws_cli_catalog(&dir, preserved).unwrap();
        assert_eq!(fs::read(catalog_path(&dir)).unwrap(), catalog_bytes);

        let preserved = preserve_aws_cli_catalog(&dir).unwrap().unwrap();
        let mut refreshed = original.clone();
        refreshed["AWS::S3::Bucket"]["properties"]["Unmapped"] = serde_json::json!({"type":"boolean"});
        fs::write(&compiled_path, serde_json::to_vec(&refreshed).unwrap()).unwrap();
        restore_aws_cli_catalog(&dir, preserved).expect("unmapped properties may change");
        let verified: Value = serde_json::from_slice(&fs::read(catalog_path(&dir)).unwrap()).unwrap();
        assert_eq!(verified["adapters"], catalog["adapters"]);
        assert_eq!(verified["source"]["compiled_schemas_sha256"], catalog["source"]["compiled_schemas_sha256"]);

        let preserved = preserve_aws_cli_catalog(&dir).unwrap().unwrap();
        refreshed["AWS::S3::Bucket"]["definitions"]["Unrelated"] = serde_json::json!({"type":"integer"});
        fs::write(&compiled_path, serde_json::to_vec(&refreshed).unwrap()).unwrap();
        restore_aws_cli_catalog(&dir, preserved).expect("a second unrelated refresh can reuse the verified mappings");

        let preserved = preserve_aws_cli_catalog(&dir).unwrap().unwrap();
        refreshed["AWS::S3::Bucket"]["definitions"]["StringValue"]["min_length"] = 6.into();
        fs::write(&compiled_path, serde_json::to_vec(&refreshed).unwrap()).unwrap();
        let stale =
            restore_aws_cli_catalog(&dir, preserved).expect_err("the nested mapped property constraint changed");
        assert!(stale.to_string().contains("--aws-cli-root"), "{stale}");

        fs::write(catalog_path(&dir), &catalog_bytes).unwrap();
        let mismatch = preserve_aws_cli_catalog(&dir)
            .expect_err("an unrelated schema cannot establish the original mapping constraints");
        assert!(mismatch.to_string().contains("--aws-cli-root"), "{mismatch}");
        fs::remove_dir_all(&dir).expect("temp dir is removable");
    }
}

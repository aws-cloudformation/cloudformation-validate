//! AWS CLI operation catalog generation for the `sync` maintenance workflow.
//!
//! The catalog derives from AWS CLI botocore service models plus CloudFormation
//! provider handler metadata, and a freshly generated catalog is structurally
//! verified against the compiled schemas. `sync` builds a new `generated/`
//! tree, so the catalog is either regenerated into it as the final `sync` step
//! (when an AWS CLI checkout is supplied) or carried into it from the existing
//! tree together with its recorded AWS CLI release (when it is not). A carried
//! catalog is reconciled with the freshly compiled schemas: adapters for types
//! that left the schemas, mappings the schemas now reject, and mappings whose
//! target property states a different contract (the types, enumerations,
//! patterns and bounds the generator reads) than when the catalog was derived
//! are dropped, and everything else is kept as it was. Either way the new tree
//! ends the sync with a catalog the build script can embed and a manifest that
//! records the AWS CLI release it derives from.

use crate::source_versions::{AWS_CLI_SOURCE, SOURCE_VERSIONS_FILE, SourceVersions};
use crate::write_source_versions;
use log::{info, warn};
use serde::{Deserialize, Serialize};
use serde_json::ser::PrettyFormatter;
use std::collections::{BTreeSet, HashMap};
use std::fmt::Write;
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
    definitions: HashMap<String, serde_json::Value>,
    #[serde(default)]
    read_only_properties: BTreeSet<String>,
    #[serde(default)]
    primary_identifier: BTreeSet<String>,
}

/// The existing catalog, its recorded AWS CLI release, and the compiled
/// schemas it agrees with, carried across a sync that does not regenerate the
/// catalog.
#[derive(Debug)]
pub struct PreservedAwsCliCatalog {
    catalog_bytes: Vec<u8>,
    aws_cli_version: String,
    derived_against: HashMap<String, CompiledPropertySurface>,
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

/// Read the existing catalog, the AWS CLI release recorded for it in the
/// existing manifest, and the existing compiled schemas it agrees with, so a
/// sync run without an AWS CLI checkout can carry the catalog into the new
/// tree and tell which of its entries the new tree's schemas still support.
/// Returns `None` when no catalog has been generated yet. Fails when the
/// existing tree is inconsistent, because a catalog its own schemas reject has
/// no definition to reconcile from.
pub fn preserve_aws_cli_catalog(generated_dir: &Path) -> anyhow::Result<Option<PreservedAwsCliCatalog>> {
    let path = catalog_path(generated_dir);
    if !path.is_file() {
        return Ok(None);
    }
    let catalog_bytes = fs::read(&path)
        .map_err(|error| anyhow::anyhow!("failed to read existing catalog {}: {error}", path.display()))?;
    let catalog = validate_catalog(&catalog_bytes)
        .map_err(|error| anyhow::anyhow!("existing catalog {} cannot be preserved: {error}", path.display()))?;
    let derived_against = read_compiled_property_surfaces(&compiled_schemas_path(generated_dir))
        .map_err(|error| anyhow::anyhow!("existing catalog {} cannot be preserved: {error}", path.display()))?;
    let invalid = invalid_mappings_against(&catalog, &derived_against);
    anyhow::ensure!(
        invalid.is_empty(),
        "existing catalog {} cannot be preserved: the existing compiled schemas reject {} mapping(s): {}; pass \
         --aws-cli-root <DIR> so sync can regenerate the catalog",
        path.display(),
        invalid.len(),
        invalid.join(", ")
    );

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
    Ok(Some(PreservedAwsCliCatalog { catalog_bytes, aws_cli_version, derived_against }))
}

/// Write the preserved catalog into `generated_dir/data`, reconciled with the
/// compiled schemas the sync generated there, and record its AWS CLI release
/// in the manifest the sync wrote there. Adapters whose resource type is no
/// longer compiled, mappings the compiled schemas reject, and mappings whose
/// target property states a different contract than in the schemas the catalog
/// was derived against are dropped; a catalog the schemas still accept in full is
/// written byte-for-byte. Nothing is added or re-derived: only an AWS CLI
/// checkout can do that.
pub fn restore_aws_cli_catalog(generated_dir: &Path, preserved: PreservedAwsCliCatalog) -> anyhow::Result<()> {
    let path = catalog_path(generated_dir);
    let compiled = read_compiled_property_surfaces(&compiled_schemas_path(generated_dir))?;
    let catalog_bytes = reconcile_catalog(preserved.catalog_bytes, &preserved.derived_against, &compiled)?;
    fs::create_dir_all(generated_dir.join("data"))?;
    fs::write(&path, &catalog_bytes)
        .map_err(|error| anyhow::anyhow!("failed to restore catalog {}: {error}", path.display()))?;
    record_aws_cli_version(generated_dir, preserved.aws_cli_version.clone())?;
    warn!(
        "Carried the existing AWS CLI operation catalog ({}) into the new tree; pass --aws-cli-root <DIR> to \
         regenerate it",
        preserved.aws_cli_version
    );
    Ok(())
}

/// The catalog bytes to publish for a carried catalog: the original bytes when
/// the compiled schemas accept every entry and state the same contract for every
/// mapped property as the schemas the catalog was derived against
/// (`derived_against`) did, otherwise the catalog with the rejected entries
/// removed, re-verified and written in the generator's format.
fn reconcile_catalog(
    catalog_bytes: Vec<u8>,
    derived_against: &HashMap<String, CompiledPropertySurface>,
    compiled: &HashMap<String, CompiledPropertySurface>,
) -> anyhow::Result<Vec<u8>> {
    let mut document: serde_json::Value = serde_json::from_slice(&catalog_bytes)
        .map_err(|error| anyhow::anyhow!("AWS CLI operation catalog is invalid JSON: {error}"))?;
    let dropped = prune_rejected_entries(&mut document, derived_against, compiled)?;
    if dropped.is_empty() {
        return Ok(catalog_bytes);
    }
    warn!(
        "Dropped {} entry(ies) the refreshed compiled schemas reject from the carried AWS CLI operation catalog: {}; \
         pass --aws-cli-root <DIR> to re-derive the catalog",
        dropped.len(),
        dropped.join(", ")
    );
    let pruned_bytes = serialize_catalog(&document)?;
    let pruned = validate_catalog(&pruned_bytes)
        .map_err(|error| anyhow::anyhow!("carried AWS CLI operation catalog is unusable after pruning: {error}"))?;
    let still_invalid = invalid_mappings_against(&pruned, compiled);
    anyhow::ensure!(
        still_invalid.is_empty(),
        "carried AWS CLI operation catalog still has {} mapping(s) the compiled schemas reject after pruning: {}",
        still_invalid.len(),
        still_invalid.join(", ")
    );
    Ok(pruned_bytes)
}

/// Remove, in place, every adapter whose type is not compiled, every mapping
/// whose target the compiled type rejects, and every mapping whose target
/// states a different contract in `compiled` than in `derived_against`, keeping
/// all other content and its order. Returns the removed entries rendered like
/// `invalid_mappings_against`.
///
/// A mapping's `unrepresentable` domain, or its absence, records which of the
/// target property's constraints the API does not enforce, as computed from
/// the botocore model against the property contract of the generation run.
/// Without that model a changed contract cannot be re-derived, and keeping the
/// mapping would either skip values the refreshed schema accepts or report
/// constraints the service may not enforce, so the mapping is dropped and the
/// runtime skips a command that supplies the parameter instead.
fn prune_rejected_entries(
    document: &mut serde_json::Value,
    derived_against: &HashMap<String, CompiledPropertySurface>,
    compiled: &HashMap<String, CompiledPropertySurface>,
) -> anyhow::Result<Vec<String>> {
    let adapters = document
        .get_mut("adapters")
        .and_then(serde_json::Value::as_array_mut)
        .ok_or_else(|| anyhow::anyhow!("AWS CLI operation catalog has no adapters array"))?;
    let mut dropped = Vec::new();
    let mut retained_adapters = Vec::with_capacity(adapters.len());
    for mut document_adapter in std::mem::take(adapters) {
        let adapter = CatalogAdapter::deserialize(&document_adapter)
            .map_err(|error| anyhow::anyhow!("AWS CLI operation catalog adapter is invalid: {error}"))?;
        let Some(schema) = compiled.get(&adapter.cfn_type) else {
            dropped.push(missing_type_description(&adapter));
            continue;
        };
        let derived_from = derived_against.get(&adapter.cfn_type);
        if !adapter.mappings.is_empty() {
            let document_mappings = document_adapter
                .get_mut("mappings")
                .and_then(serde_json::Value::as_array_mut)
                .ok_or_else(|| anyhow::anyhow!("AWS CLI operation catalog adapter has no mappings array"))?;
            let mut retained_mappings = Vec::with_capacity(document_mappings.len());
            for (mapping, document_mapping) in adapter.mappings.iter().zip(std::mem::take(document_mappings)) {
                match carried_mapping_rejection_reason(adapter.phase, &mapping.target, derived_from, schema) {
                    Some(reason) => dropped.push(rejected_mapping_description(&adapter, &mapping.target, reason)),
                    None => retained_mappings.push(document_mapping),
                }
            }
            *document_mappings = retained_mappings;
        }
        retained_adapters.push(document_adapter);
    }
    *adapters = retained_adapters;
    Ok(dropped)
}

/// Why a carried mapping onto `target` cannot be kept: the compiled schema
/// rejects it, or states a different contract for the property than the schema
/// the catalog was derived against (`derived_from`, absent when that schema did
/// not compile the type at all).
fn carried_mapping_rejection_reason(
    phase: CatalogPhase,
    target: &str,
    derived_from: Option<&CompiledPropertySurface>,
    schema: &CompiledPropertySurface,
) -> Option<&'static str> {
    if let Some(reason) = invalid_target_reason(phase, target, schema) {
        return Some(reason);
    }
    let derived_contract = derived_from.and_then(|derived_from| property_contract(derived_from, target));
    (derived_contract != property_contract(schema, target)).then_some("changed property definition")
}

/// Keywords whose value the catalog generator reads as written when it decides
/// that a parameter maps onto a property and derives the mapping's
/// `unrepresentable` domain.
const CONTRACT_VALUE_KEYWORDS: [&str; 10] = [
    "additional_properties",
    "enum",
    "max_items",
    "max_length",
    "maximum",
    "min_items",
    "min_length",
    "minimum",
    "pattern",
    "required",
];

/// The part of the definition of `target` on `schema` that the catalog
/// generator consumes: the value types as a set, the keywords in
/// [`CONTRACT_VALUE_KEYWORDS`], and the item, member and alternative schemas
/// projected the same way, with every `ref_name` reference replaced by the
/// referenced definition. Keywords the generator never reads (`format`,
/// `description`, ...) and alternatives stating nothing it reads are left out,
/// so two definitions project equal exactly when the generator would derive the
/// same mapping from both. A reference back into a definition already being
/// resolved stays the bare name, which both sides of a comparison render
/// identically.
fn property_contract(schema: &CompiledPropertySurface, target: &str) -> Option<serde_json::Value> {
    schema.properties.get(target).map(|node| project_contract(node, &schema.definitions, &mut Vec::new()))
}

fn project_contract<'a>(
    node: &'a serde_json::Value,
    definitions: &'a HashMap<String, serde_json::Value>,
    resolving: &mut Vec<&'a str>,
) -> serde_json::Value {
    let Some(fields) = node.as_object() else {
        return serde_json::Value::Object(serde_json::Map::new());
    };
    let reference = fields.get("ref_name").and_then(serde_json::Value::as_str);
    if let Some(name) = reference
        && !resolving.contains(&name)
    {
        let Some(definition) = definitions.get(name) else {
            return serde_json::Value::Object(serde_json::Map::new());
        };
        resolving.push(name);
        let contract = project_contract(definition, definitions, resolving);
        resolving.pop();
        return contract;
    }

    let mut contract = serde_json::Map::new();
    if let Some(name) = reference {
        contract.insert("ref_name".to_string(), serde_json::Value::from(name));
    }
    if let Some(types) = fields.get("type") {
        contract.insert("type".to_string(), type_set(types));
    }
    for keyword in CONTRACT_VALUE_KEYWORDS {
        if let Some(value) = fields.get(keyword) {
            contract.insert(keyword.to_string(), value.clone());
        }
    }
    if let Some(items) = fields.get("items") {
        let items = project_contract(items, definitions, resolving);
        if !is_empty_contract(&items) {
            contract.insert("items".to_string(), items);
        }
    }
    if let Some(properties) = fields.get("properties").and_then(serde_json::Value::as_object)
        && !properties.is_empty()
    {
        let members = properties
            .iter()
            .map(|(name, member)| (name.clone(), project_contract(member, definitions, resolving)))
            .collect();
        contract.insert("properties".to_string(), serde_json::Value::Object(members));
    }
    for keyword in ["any_of", "one_of"] {
        if let Some(alternatives) = fields.get(keyword).and_then(serde_json::Value::as_array) {
            let alternatives: Vec<serde_json::Value> = alternatives
                .iter()
                .map(|alternative| project_contract(alternative, definitions, resolving))
                .filter(|alternative| !is_empty_contract(alternative))
                .collect();
            if !alternatives.is_empty() {
                contract.insert(keyword.to_string(), serde_json::Value::Array(alternatives));
            }
        }
    }
    serde_json::Value::Object(contract)
}

/// A `type` keyword as the sorted set of type names it declares, so a reordered
/// type list reads the same, as it does to the generator.
fn type_set(types: &serde_json::Value) -> serde_json::Value {
    let names: BTreeSet<&str> = match types {
        serde_json::Value::String(name) => BTreeSet::from([name.as_str()]),
        serde_json::Value::Array(names) => names.iter().filter_map(serde_json::Value::as_str).collect(),
        _ => BTreeSet::new(),
    };
    serde_json::Value::Array(names.into_iter().map(serde_json::Value::from).collect())
}

fn is_empty_contract(contract: &serde_json::Value) -> bool {
    contract.as_object().is_some_and(serde_json::Map::is_empty)
}

/// Serialize a catalog document the way the generator does: one-space
/// indentation, a trailing newline, and every character outside printable
/// ASCII escaped as `\uXXXX` (UTF-16 units), so a pruned catalog differs from
/// the generated one only by the removed entries.
fn serialize_catalog(document: &serde_json::Value) -> anyhow::Result<Vec<u8>> {
    let mut pretty = Vec::new();
    let mut serializer = serde_json::Serializer::with_formatter(&mut pretty, PrettyFormatter::with_indent(b" "));
    document.serialize(&mut serializer)?;
    let pretty = String::from_utf8(pretty)?;

    let mut ascii = String::with_capacity(pretty.len() + 1);
    for character in pretty.chars() {
        if character == '\n' || (' '..='~').contains(&character) {
            ascii.push(character);
        } else {
            for unit in character.encode_utf16(&mut [0; 2]) {
                write!(ascii, "\\u{unit:04x}")?;
            }
        }
    }
    ascii.push('\n');
    Ok(ascii.into_bytes())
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
    let invalid = invalid_mappings_against(&catalog, &read_compiled_property_surfaces(&compiled_schemas)?);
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

fn read_compiled_property_surfaces(
    compiled_schemas_path: &Path,
) -> anyhow::Result<HashMap<String, CompiledPropertySurface>> {
    serde_json::from_slice(&fs::read(compiled_schemas_path).map_err(|error| {
        anyhow::anyhow!("failed to read compiled schemas {}: {error}", compiled_schemas_path.display())
    })?)
    .map_err(|error| anyhow::anyhow!("failed to parse compiled schemas {}: {error}", compiled_schemas_path.display()))
}

/// Mappings the compiled schemas cannot satisfy, rendered as
/// `service:Operation -> Type.Property (reason)`.
fn invalid_mappings_against(
    catalog: &AwsCliOperationCatalog,
    compiled: &HashMap<String, CompiledPropertySurface>,
) -> Vec<String> {
    let mut invalid = Vec::new();
    for adapter in &catalog.adapters {
        let Some(schema) = compiled.get(&adapter.cfn_type) else {
            invalid.push(missing_type_description(adapter));
            continue;
        };
        for mapping in &adapter.mappings {
            if let Some(reason) = invalid_target_reason(adapter.phase, &mapping.target, schema) {
                invalid.push(rejected_mapping_description(adapter, &mapping.target, reason));
            }
        }
    }
    invalid
}

fn missing_type_description(adapter: &CatalogAdapter) -> String {
    format!("{}:{} -> {} (missing type)", adapter.service, adapter.operation, adapter.cfn_type)
}

fn rejected_mapping_description(adapter: &CatalogAdapter, target: &str, reason: &str) -> String {
    format!("{}:{} -> {}.{target} ({reason})", adapter.service, adapter.operation, adapter.cfn_type)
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
    /// Two adapters as the generator writes them (sorted keys, one-space indent,
    /// non-ASCII escaped), with the content the typed catalog structs drop.
    const GENERATED_CATALOG: &[u8] = br#"{
 "adapters": [
  {
   "cfn_type": "AWS::S3::Bucket",
   "ignored_inputs": [
    "ExpectedBucketOwner"
   ],
   "mappings": [
    {
     "source": "Bucket",
     "target": "BucketName",
     "unrepresentable": {
      "max_length": 63,
      "pattern": {
       "api": "^(?:[a-z0-9.'\u2019\ud800\udc00-]+)$",
       "cloudformation": "^[a-z0-9.-]+$"
      }
     }
    },
    {
     "source": "ObjectLockEnabledForBucket",
     "target": "ObjectLockEnabled"
    }
   ],
   "operation": "CreateBucket",
   "phase": "create",
   "service": "s3"
  },
  {
   "cfn_type": "AWS::S3::BucketPolicy",
   "mappings": [
    {
     "source": "Bucket",
     "target": "Bucket"
    }
   ],
   "operation": "DeleteBucketPolicy",
   "phase": "delete",
   "service": "s3"
  }
 ],
 "format_version": 1,
 "source": {
  "aws_cli_version": "2.36.43",
  "compiled_schemas_sha256": "old",
  "compiled_type_count": 2
 }
}
"#;
    /// `GENERATED_CATALOG` with a trailing `Tags` mapping whose domain was derived from a `Tag` definition.
    const GENERATED_CATALOG_WITH_TAGS_MAPPING: &[u8] = br#"{
 "adapters": [
  {
   "cfn_type": "AWS::S3::Bucket",
   "ignored_inputs": [
    "ExpectedBucketOwner"
   ],
   "mappings": [
    {
     "source": "Bucket",
     "target": "BucketName",
     "unrepresentable": {
      "max_length": 63,
      "pattern": {
       "api": "^(?:[a-z0-9.'\u2019\ud800\udc00-]+)$",
       "cloudformation": "^[a-z0-9.-]+$"
      }
     }
    },
    {
     "source": "ObjectLockEnabledForBucket",
     "target": "ObjectLockEnabled"
    },
    {
     "source": "Tags",
     "target": "Tags",
     "unrepresentable": {
      "tag_value": {
       "max_length": 256
      }
     }
    }
   ],
   "operation": "CreateBucket",
   "phase": "create",
   "service": "s3"
  },
  {
   "cfn_type": "AWS::S3::BucketPolicy",
   "mappings": [
    {
     "source": "Bucket",
     "target": "Bucket"
    }
   ],
   "operation": "DeleteBucketPolicy",
   "phase": "delete",
   "service": "s3"
  }
 ],
 "format_version": 1,
 "source": {
  "aws_cli_version": "2.36.43",
  "compiled_schemas_sha256": "old",
  "compiled_type_count": 2
 }
}
"#;
    const GENERATED_CATALOG_WITHOUT_OBJECT_LOCK_MAPPING: &[u8] = br#"{
 "adapters": [
  {
   "cfn_type": "AWS::S3::Bucket",
   "ignored_inputs": [
    "ExpectedBucketOwner"
   ],
   "mappings": [
    {
     "source": "Bucket",
     "target": "BucketName",
     "unrepresentable": {
      "max_length": 63,
      "pattern": {
       "api": "^(?:[a-z0-9.'\u2019\ud800\udc00-]+)$",
       "cloudformation": "^[a-z0-9.-]+$"
      }
     }
    }
   ],
   "operation": "CreateBucket",
   "phase": "create",
   "service": "s3"
  },
  {
   "cfn_type": "AWS::S3::BucketPolicy",
   "mappings": [
    {
     "source": "Bucket",
     "target": "Bucket"
    }
   ],
   "operation": "DeleteBucketPolicy",
   "phase": "delete",
   "service": "s3"
  }
 ],
 "format_version": 1,
 "source": {
  "aws_cli_version": "2.36.43",
  "compiled_schemas_sha256": "old",
  "compiled_type_count": 2
 }
}
"#;
    const GENERATED_CATALOG_WITHOUT_BUCKET_POLICY_ADAPTER: &[u8] = br#"{
 "adapters": [
  {
   "cfn_type": "AWS::S3::Bucket",
   "ignored_inputs": [
    "ExpectedBucketOwner"
   ],
   "mappings": [
    {
     "source": "Bucket",
     "target": "BucketName",
     "unrepresentable": {
      "max_length": 63,
      "pattern": {
       "api": "^(?:[a-z0-9.'\u2019\ud800\udc00-]+)$",
       "cloudformation": "^[a-z0-9.-]+$"
      }
     }
    },
    {
     "source": "ObjectLockEnabledForBucket",
     "target": "ObjectLockEnabled"
    }
   ],
   "operation": "CreateBucket",
   "phase": "create",
   "service": "s3"
  }
 ],
 "format_version": 1,
 "source": {
  "aws_cli_version": "2.36.43",
  "compiled_schemas_sha256": "old",
  "compiled_type_count": 2
 }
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

        fn write_compiled_schemas(&self, compiled: &HashMap<String, CompiledPropertySurface>) {
            let path = compiled_schemas_path(&self.0);
            fs::create_dir_all(path.parent().expect("compiled schemas have a parent")).expect("parent is writable");
            fs::write(path, compiled_schemas_json(compiled)).expect("test file is writable");
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn surface(properties: &[&str], read_only: &[&str], primary: &[&str]) -> CompiledPropertySurface {
        CompiledPropertySurface {
            properties: properties.iter().map(|name| (name.to_string(), serde_json::json!({}))).collect(),
            definitions: HashMap::new(),
            read_only_properties: read_only.iter().map(|name| name.to_string()).collect(),
            primary_identifier: primary.iter().map(|name| name.to_string()).collect(),
        }
    }

    fn compiled(properties: &[&str], read_only: &[&str], primary: &[&str]) -> HashMap<String, CompiledPropertySurface> {
        HashMap::from([("AWS::S3::Bucket".to_string(), surface(properties, read_only, primary))])
    }

    /// `compiled` with the property definition on `AWS::S3::Bucket` named `property` replaced.
    fn with_property_definition(
        mut compiled: HashMap<String, CompiledPropertySurface>,
        property: &str,
        definition: serde_json::Value,
    ) -> HashMap<String, CompiledPropertySurface> {
        let bucket = compiled.get_mut("AWS::S3::Bucket").expect("fixture compiles AWS::S3::Bucket");
        bucket.properties.insert(property.to_string(), definition);
        compiled
    }

    /// `compiled` with the `AWS::S3::Bucket` definition named `name` replaced.
    fn with_definition(
        mut compiled: HashMap<String, CompiledPropertySurface>,
        name: &str,
        definition: serde_json::Value,
    ) -> HashMap<String, CompiledPropertySurface> {
        let bucket = compiled.get_mut("AWS::S3::Bucket").expect("fixture compiles AWS::S3::Bucket");
        bucket.definitions.insert(name.to_string(), definition);
        compiled
    }

    fn compiled_schemas_json(compiled: &HashMap<String, CompiledPropertySurface>) -> Vec<u8> {
        let document: serde_json::Map<String, serde_json::Value> = compiled
            .iter()
            .map(|(type_name, schema)| {
                (
                    type_name.clone(),
                    serde_json::json!({
                        "properties": schema.properties,
                        "definitions": schema.definitions,
                        "read_only_properties": schema.read_only_properties,
                        "primary_identifier": schema.primary_identifier,
                    }),
                )
            })
            .collect();
        serde_json::to_vec(&document).expect("compiled schema fixture serializes")
    }

    fn bucket_policy_surface() -> CompiledPropertySurface {
        surface(&["Bucket", "PolicyDocument"], &[], &["Bucket"])
    }

    /// The schemas `GENERATED_CATALOG` agrees with in full.
    fn generated_catalog_schemas() -> HashMap<String, CompiledPropertySurface> {
        let mut compiled = compiled(&["BucketName", "ObjectLockEnabled"], &[], &["BucketName"]);
        compiled.insert("AWS::S3::BucketPolicy".to_string(), bucket_policy_surface());
        compiled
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
    fn preserved_catalog_carries_exact_bytes_recorded_aws_cli_version_and_existing_schemas() {
        let generated = TestDirectory::new("preserve-some");
        generated.write_data_file(AWS_CLI_OPERATION_CATALOG_FILE, VALID_CATALOG);
        generated.write_data_file(SOURCE_VERSIONS_FILE, EXISTING_MANIFEST);
        generated.write_compiled_schemas(&compiled(&["BucketName"], &[], &["BucketName"]));

        let preserved = preserve_aws_cli_catalog(generated.path()).expect("valid catalog preserves").expect("exists");

        assert_eq!(preserved.catalog_bytes, VALID_CATALOG);
        assert_eq!(preserved.aws_cli_version, format!("{AWS_CLI_SOURCE}@2.36.43"));
        assert_eq!(preserved.derived_against.keys().collect::<Vec<_>>(), vec!["AWS::S3::Bucket"]);
    }

    #[test]
    fn preserving_a_catalog_whose_manifest_lacks_aws_cli_version_fails_clearly() {
        let generated = TestDirectory::new("preserve-no-provenance");
        generated.write_data_file(AWS_CLI_OPERATION_CATALOG_FILE, VALID_CATALOG);
        generated.write_data_file(SOURCE_VERSIONS_FILE, REFRESHED_SYNC_MANIFEST);
        generated.write_compiled_schemas(&compiled(&["BucketName"], &[], &["BucketName"]));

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
    fn preserving_a_catalog_without_existing_compiled_schemas_fails_clearly() {
        let generated = TestDirectory::new("preserve-no-schemas");
        generated.write_data_file(AWS_CLI_OPERATION_CATALOG_FILE, VALID_CATALOG);
        generated.write_data_file(SOURCE_VERSIONS_FILE, EXISTING_MANIFEST);

        let error = preserve_aws_cli_catalog(generated.path()).expect_err("missing schemas must fail");

        assert!(error.to_string().contains("cannot be preserved"));
        assert!(error.to_string().contains("failed to read compiled schemas"));
    }

    #[test]
    fn preserving_a_catalog_its_own_compiled_schemas_reject_fails_clearly() {
        let generated = TestDirectory::new("preserve-inconsistent");
        generated.write_data_file(AWS_CLI_OPERATION_CATALOG_FILE, VALID_CATALOG);
        generated.write_data_file(SOURCE_VERSIONS_FILE, EXISTING_MANIFEST);
        generated.write_compiled_schemas(&compiled(&["BucketName"], &["BucketName"], &[]));

        let error = preserve_aws_cli_catalog(generated.path()).expect_err("inconsistent tree must fail");

        assert!(error.to_string().contains("cannot be preserved"));
        assert!(error.to_string().contains("s3:CreateBucket -> AWS::S3::Bucket.BucketName (read-only property)"));
        assert!(error.to_string().contains("--aws-cli-root"));
    }

    #[test]
    fn committed_catalog_is_preservable_from_the_committed_tree() {
        let committed = Path::new(env!("CARGO_MANIFEST_DIR")).join("generated");

        let preserved = preserve_aws_cli_catalog(&committed).expect("committed tree is consistent").expect("exists");

        assert!(preserved.aws_cli_version.starts_with(AWS_CLI_SOURCE));
    }

    fn preserved_catalog(
        label: &str,
        catalog: &[u8],
        derived_against: &HashMap<String, CompiledPropertySurface>,
    ) -> PreservedAwsCliCatalog {
        let existing = TestDirectory::new(label);
        existing.write_data_file(AWS_CLI_OPERATION_CATALOG_FILE, catalog);
        existing.write_data_file(SOURCE_VERSIONS_FILE, EXISTING_MANIFEST);
        existing.write_compiled_schemas(derived_against);
        preserve_aws_cli_catalog(existing.path()).expect("valid catalog preserves").expect("exists")
    }

    fn staged_tree(label: &str, compiled: &HashMap<String, CompiledPropertySurface>) -> TestDirectory {
        let staged = TestDirectory::new(label);
        staged.write_data_file(SOURCE_VERSIONS_FILE, REFRESHED_SYNC_MANIFEST);
        staged.write_compiled_schemas(compiled);
        staged
    }

    fn assert_refreshed_manifest_records_aws_cli_version(staged: &TestDirectory) {
        let manifest = SourceVersions::read(&source_versions_path(staged.path())).expect("manifest is valid");
        assert_eq!(manifest.aws_cli_version.as_deref(), Some("https://github.com/aws/aws-cli@2.36.43"));
        assert_eq!(manifest.cfn_lint_version, "https://github.com/aws-cloudformation/cfn-lint@1.61.0");
        assert_eq!(
            manifest.resource_schema_version,
            "https://github.com/aws-cloudformation/resource-provider-enhanced-schemas@2026-12-01T18:13:08Z"
        );
    }

    #[test]
    fn restore_with_agreeing_schemas_writes_exact_catalog_bytes_and_recorded_version_into_refreshed_manifest() {
        let existing = compiled(&["BucketName"], &[], &["BucketName"]);
        let preserved = preserved_catalog("restore-existing", VALID_CATALOG, &existing);
        let staged = staged_tree("restore-staged", &existing);

        restore_aws_cli_catalog(staged.path(), preserved).expect("restore succeeds");

        assert_eq!(fs::read(catalog_path(staged.path())).expect("restored catalog is readable"), VALID_CATALOG);
        assert_refreshed_manifest_records_aws_cli_version(&staged);
    }

    #[test]
    fn restore_keeps_exact_catalog_bytes_when_only_unmapped_properties_change() {
        let preserved =
            preserved_catalog("restore-unmapped-change-existing", GENERATED_CATALOG, &generated_catalog_schemas());
        let mut refreshed = generated_catalog_schemas();
        refreshed.get_mut("AWS::S3::Bucket").expect("fixture compiles AWS::S3::Bucket").properties.insert(
            "VersioningConfiguration".to_string(),
            serde_json::json!({"type": "object", "properties": {"Status": {"enum": ["Enabled", "Suspended"]}}}),
        );
        let staged = staged_tree("restore-unmapped-change-staged", &refreshed);

        restore_aws_cli_catalog(staged.path(), preserved).expect("restore succeeds");

        assert_eq!(fs::read(catalog_path(staged.path())).expect("restored catalog is readable"), GENERATED_CATALOG);
        assert_refreshed_manifest_records_aws_cli_version(&staged);
    }

    #[test]
    fn restore_drops_only_the_mappings_the_refreshed_schemas_reject() {
        let preserved =
            preserved_catalog("restore-prune-mapping-existing", GENERATED_CATALOG, &generated_catalog_schemas());
        let mut refreshed = compiled(&["BucketName", "ObjectLockEnabled"], &["ObjectLockEnabled"], &["BucketName"]);
        refreshed.insert("AWS::S3::BucketPolicy".to_string(), bucket_policy_surface());
        let staged = staged_tree("restore-prune-mapping-staged", &refreshed);

        restore_aws_cli_catalog(staged.path(), preserved).expect("restore succeeds");

        assert_eq!(
            fs::read(catalog_path(staged.path())).expect("restored catalog is readable"),
            GENERATED_CATALOG_WITHOUT_OBJECT_LOCK_MAPPING
        );
        assert_refreshed_manifest_records_aws_cli_version(&staged);
    }

    #[test]
    fn restore_drops_only_the_mappings_whose_property_definition_changed() {
        let preserved =
            preserved_catalog("restore-changed-definition-existing", GENERATED_CATALOG, &generated_catalog_schemas());
        let refreshed = with_property_definition(
            generated_catalog_schemas(),
            "ObjectLockEnabled",
            serde_json::json!({"type": "boolean"}),
        );
        let staged = staged_tree("restore-changed-definition-staged", &refreshed);

        restore_aws_cli_catalog(staged.path(), preserved).expect("restore succeeds");

        assert_eq!(
            fs::read(catalog_path(staged.path())).expect("restored catalog is readable"),
            GENERATED_CATALOG_WITHOUT_OBJECT_LOCK_MAPPING
        );
        assert_refreshed_manifest_records_aws_cli_version(&staged);
    }

    /// `generated_catalog_schemas()` with a `Tags` list whose `Tag` definition bounds the tag value.
    fn generated_catalog_schemas_with_tag_value_max_length(
        max_length: u64,
    ) -> HashMap<String, CompiledPropertySurface> {
        let compiled = with_property_definition(
            generated_catalog_schemas(),
            "Tags",
            serde_json::json!({"type": "array", "items": {"ref_name": "Tag"}}),
        );
        with_definition(
            compiled,
            "Tag",
            serde_json::json!({
                "type": "object",
                "properties": {"Key": {"type": "string"}, "Value": {"type": "string", "max_length": max_length}}
            }),
        )
    }

    #[test]
    fn restore_drops_mappings_whose_property_definition_changed_behind_a_reference() {
        let preserved = preserved_catalog(
            "restore-changed-reference-existing",
            GENERATED_CATALOG_WITH_TAGS_MAPPING,
            &generated_catalog_schemas_with_tag_value_max_length(256),
        );
        let staged =
            staged_tree("restore-changed-reference-staged", &generated_catalog_schemas_with_tag_value_max_length(128));

        restore_aws_cli_catalog(staged.path(), preserved).expect("restore succeeds");

        assert_eq!(fs::read(catalog_path(staged.path())).expect("restored catalog is readable"), GENERATED_CATALOG);
    }

    #[test]
    fn restore_keeps_mappings_whose_referenced_definition_is_unchanged() {
        let preserved = preserved_catalog(
            "restore-same-reference-existing",
            GENERATED_CATALOG_WITH_TAGS_MAPPING,
            &generated_catalog_schemas_with_tag_value_max_length(256),
        );
        let staged =
            staged_tree("restore-same-reference-staged", &generated_catalog_schemas_with_tag_value_max_length(256));

        restore_aws_cli_catalog(staged.path(), preserved).expect("restore succeeds");

        assert_eq!(
            fs::read(catalog_path(staged.path())).expect("restored catalog is readable"),
            GENERATED_CATALOG_WITH_TAGS_MAPPING
        );
    }

    #[test]
    fn property_contract_resolves_a_self_referencing_definition_once() {
        let compiled = with_definition(
            with_property_definition(compiled(&[], &[], &[]), "Root", serde_json::json!({"ref_name": "Node"})),
            "Node",
            serde_json::json!({"type": "object", "properties": {"Child": {"ref_name": "Node"}}}),
        );
        let bucket = compiled.get("AWS::S3::Bucket").expect("fixture compiles AWS::S3::Bucket");

        let contract = property_contract(bucket, "Root").expect("Root is defined");

        assert_eq!(contract, serde_json::json!({"type": ["object"], "properties": {"Child": {"ref_name": "Node"}}}));
        assert!(property_contract(bucket, "Missing").is_none());
    }

    const CHANGED_PROPERTY_DEFINITION: Option<&str> = Some("changed property definition");

    /// `AWS::S3::Bucket` compiling `BucketName` as `definition`.
    fn bucket_name_defined_as(definition: serde_json::Value) -> HashMap<String, CompiledPropertySurface> {
        with_property_definition(compiled(&["BucketName"], &[], &[]), "BucketName", definition)
    }

    /// `AWS::S3::Bucket` compiling `Tags` as a list of `Tag` items whose `Value` member is `value`.
    fn tags_with_tag_value(value: serde_json::Value) -> HashMap<String, CompiledPropertySurface> {
        with_definition(
            with_property_definition(
                compiled(&["Tags"], &[], &[]),
                "Tags",
                serde_json::json!({"type": "array", "items": {"ref_name": "Tag"}}),
            ),
            "Tag",
            serde_json::json!({"type": "object", "properties": {"Key": {"type": "string"}, "Value": value}}),
        )
    }

    /// Why a create mapping onto `target`, carried from `derived_against`, is rejected by `refreshed`.
    fn create_mapping_rejection(
        target: &str,
        derived_against: &HashMap<String, CompiledPropertySurface>,
        refreshed: &HashMap<String, CompiledPropertySurface>,
    ) -> Option<&'static str> {
        carried_mapping_rejection_reason(
            CatalogPhase::Create,
            target,
            derived_against.get("AWS::S3::Bucket"),
            refreshed.get("AWS::S3::Bucket").expect("fixture compiles AWS::S3::Bucket"),
        )
    }

    #[test]
    fn keywords_the_generator_does_not_read_do_not_change_a_property_contract() {
        let bounded = serde_json::json!({"type": "string", "pattern": "^[a-z]+$", "max_length": 64});
        let with_format = serde_json::json!({
            "type": "string", "pattern": "^[a-z]+$", "max_length": 64, "format": "AWS::IAM::Role.Name"
        });
        let described =
            serde_json::json!({"type": "string", "pattern": "^[a-z]+$", "max_length": 64, "description": "name"});
        let formatted = serde_json::json!({"type": "string", "format": "AWS::IAM::Role.Arn"});
        let alternative_formats = serde_json::json!({
            "type": "string", "any_of": [{"format": "AWS::IAM::Role.Arn"}, {"format": "AWS::IAM::Role.Name"}]
        });

        assert_eq!(
            create_mapping_rejection(
                "BucketName",
                &bucket_name_defined_as(bounded.clone()),
                &bucket_name_defined_as(with_format)
            ),
            None
        );
        assert_eq!(
            create_mapping_rejection(
                "BucketName",
                &bucket_name_defined_as(bounded),
                &bucket_name_defined_as(described)
            ),
            None
        );
        assert_eq!(
            create_mapping_rejection(
                "BucketName",
                &bucket_name_defined_as(formatted),
                &bucket_name_defined_as(alternative_formats)
            ),
            None
        );
    }

    #[test]
    fn a_reordered_type_list_does_not_change_a_property_contract() {
        assert_eq!(
            create_mapping_rejection(
                "BucketName",
                &bucket_name_defined_as(serde_json::json!({"type": ["object", "string"]})),
                &bucket_name_defined_as(serde_json::json!({"type": ["string", "object"]}))
            ),
            None
        );
    }

    #[test]
    fn a_format_added_behind_a_reference_does_not_change_a_property_contract() {
        let derived = tags_with_tag_value(serde_json::json!({"type": "string", "max_length": 256}));
        let refreshed = tags_with_tag_value(
            serde_json::json!({"type": "string", "max_length": 256, "format": "AWS::KMS::Key.Arn"}),
        );

        assert_eq!(create_mapping_rejection("Tags", &derived, &refreshed), None);
    }

    #[test]
    fn a_changed_type_set_changes_a_property_contract() {
        assert_eq!(
            create_mapping_rejection(
                "BucketName",
                &bucket_name_defined_as(serde_json::json!({"type": "string"})),
                &bucket_name_defined_as(serde_json::json!({"type": ["string", "object"]}))
            ),
            CHANGED_PROPERTY_DEFINITION
        );
    }

    #[test]
    fn changed_value_constraints_change_a_property_contract() {
        let string = |constraints: serde_json::Value| {
            let mut definition = serde_json::json!({"type": "string"});
            definition.as_object_mut().expect("object").extend(constraints.as_object().expect("object").clone());
            definition
        };
        let integer = |constraints: serde_json::Value| {
            let mut definition = serde_json::json!({"type": "integer"});
            definition.as_object_mut().expect("object").extend(constraints.as_object().expect("object").clone());
            definition
        };
        let list = |items: serde_json::Value, constraints: serde_json::Value| {
            let mut definition = serde_json::json!({"type": "array", "items": items});
            definition.as_object_mut().expect("object").extend(constraints.as_object().expect("object").clone());
            definition
        };
        let changes = [
            (string(serde_json::json!({"enum": ["A"]})), string(serde_json::json!({"enum": ["A", "B"]}))),
            (string(serde_json::json!({"pattern": "^[a-z]+$"})), string(serde_json::json!({"pattern": "^[a-z0-9]+$"}))),
            (string(serde_json::json!({"max_length": 64})), string(serde_json::json!({"max_length": 63}))),
            (string(serde_json::json!({"min_length": 1})), string(serde_json::json!({"min_length": 3}))),
            (integer(serde_json::json!({"maximum": 10})), integer(serde_json::json!({"maximum": 20}))),
            (integer(serde_json::json!({"minimum": 1})), integer(serde_json::json!({}))),
            (
                list(serde_json::json!({"type": "string"}), serde_json::json!({"max_items": 5})),
                list(serde_json::json!({"type": "string"}), serde_json::json!({"max_items": 10})),
            ),
            (
                list(serde_json::json!({"type": "string"}), serde_json::json!({"min_items": 1})),
                list(serde_json::json!({"type": "string"}), serde_json::json!({})),
            ),
            (
                list(serde_json::json!({"type": "string"}), serde_json::json!({})),
                list(serde_json::json!({"type": "string", "max_length": 8}), serde_json::json!({})),
            ),
            (
                list(serde_json::json!({"type": "string"}), serde_json::json!({})),
                list(serde_json::json!({"type": "integer"}), serde_json::json!({})),
            ),
        ];

        for (derived, refreshed) in changes {
            assert_eq!(
                create_mapping_rejection(
                    "BucketName",
                    &bucket_name_defined_as(derived.clone()),
                    &bucket_name_defined_as(refreshed.clone())
                ),
                CHANGED_PROPERTY_DEFINITION,
                "{derived} -> {refreshed}"
            );
        }
    }

    #[test]
    fn restore_keeps_exact_catalog_bytes_when_only_formats_change() {
        let preserved =
            preserved_catalog("restore-format-change-existing", GENERATED_CATALOG, &generated_catalog_schemas());
        let refreshed = with_property_definition(
            generated_catalog_schemas(),
            "BucketName",
            serde_json::json!({"format": "AWS::S3::Bucket.Name"}),
        );
        let staged = staged_tree("restore-format-change-staged", &refreshed);

        restore_aws_cli_catalog(staged.path(), preserved).expect("restore succeeds");

        assert_eq!(fs::read(catalog_path(staged.path())).expect("restored catalog is readable"), GENERATED_CATALOG);
        assert_refreshed_manifest_records_aws_cli_version(&staged);
    }

    #[test]
    fn restore_drops_adapters_whose_type_left_the_schemas() {
        let preserved =
            preserved_catalog("restore-prune-adapter-existing", GENERATED_CATALOG, &generated_catalog_schemas());
        let refreshed = compiled(&["BucketName", "ObjectLockEnabled"], &[], &["BucketName"]);
        let staged = staged_tree("restore-prune-adapter-staged", &refreshed);

        restore_aws_cli_catalog(staged.path(), preserved).expect("restore succeeds");

        assert_eq!(
            fs::read(catalog_path(staged.path())).expect("restored catalog is readable"),
            GENERATED_CATALOG_WITHOUT_BUCKET_POLICY_ADAPTER
        );
        assert_refreshed_manifest_records_aws_cli_version(&staged);
    }

    #[test]
    fn restore_fails_when_pruning_leaves_no_adapters() {
        let preserved =
            preserved_catalog("restore-prune-all-existing", GENERATED_CATALOG, &generated_catalog_schemas());
        let staged = staged_tree("restore-prune-all-staged", &HashMap::new());

        let error = restore_aws_cli_catalog(staged.path(), preserved).expect_err("empty catalog must fail");

        assert!(error.to_string().contains("unusable after pruning"));
        assert!(error.to_string().contains("contains no adapters"));
        assert!(!catalog_path(staged.path()).exists());
    }

    #[test]
    fn restore_fails_when_staged_compiled_schemas_are_missing() {
        let preserved = preserved_catalog(
            "restore-no-schemas-existing",
            VALID_CATALOG,
            &compiled(&["BucketName"], &[], &["BucketName"]),
        );
        let staged = TestDirectory::new("restore-no-schemas-staged");
        staged.write_data_file(SOURCE_VERSIONS_FILE, REFRESHED_SYNC_MANIFEST);

        let error = restore_aws_cli_catalog(staged.path(), preserved).expect_err("missing schemas must fail");

        assert!(error.to_string().contains("failed to read compiled schemas"));
        assert!(!catalog_path(staged.path()).exists());
    }

    #[test]
    fn generator_formatted_catalog_round_trips_byte_for_byte() {
        let document: serde_json::Value = serde_json::from_slice(GENERATED_CATALOG).expect("fixture parses");

        assert_eq!(serialize_catalog(&document).expect("fixture serializes"), GENERATED_CATALOG);
    }

    #[test]
    fn committed_catalog_round_trips_byte_for_byte_through_the_restore_serializer() {
        let committed_path = catalog_path(&Path::new(env!("CARGO_MANIFEST_DIR")).join("generated"));
        let committed = fs::read(&committed_path).expect("committed catalog is readable");
        let document: serde_json::Value = serde_json::from_slice(&committed).expect("committed catalog parses");

        let serialized = serialize_catalog(&document).expect("committed catalog serializes");

        assert!(
            serialized == committed,
            "restore serializer diverges from the generator for {}",
            committed_path.display()
        );
    }
}

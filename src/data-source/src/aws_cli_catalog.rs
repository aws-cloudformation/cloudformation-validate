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
//! patterns and bounds the generator reads) than in the compiled schemas the
//! catalog was last valid against are dropped, and everything else is kept as
//! it was. The catalog records the digest of those schemas, so the carry first
//! proves that the existing tree still holds them and then records the digest
//! of the schemas it reconciled against. Either way the new tree ends the sync
//! with a catalog the build script can embed and a manifest that records the
//! AWS CLI release it derives from.

use crate::source_versions::{AWS_CLI_SOURCE, SOURCE_VERSIONS_FILE, SourceVersions};
use crate::write_source_versions;
use log::{info, warn};
use serde::{Deserialize, Serialize};
use serde_json::ser::PrettyFormatter;
use sha2::{Digest, Sha256};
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
    /// SHA-256 of the compiled schemas file the catalog was generated against or last reconciled with.
    #[serde(default)]
    compiled_schemas_sha256: String,
}

const SHA256_HEX_LENGTH: usize = 64;

/// Remedy every refusal of the source-less carry ends with.
const REGENERATE_REMEDY: &str = "pass --aws-cli-root <DIR> so sync can regenerate the catalog";

/// Keys of the catalog's `source` block that describe the compiled schemas
/// file, refreshed whenever a carried catalog is reconciled against another one.
const COMPILED_SCHEMAS_SHA256_KEY: &str = "compiled_schemas_sha256";
const COMPILED_TYPE_COUNT_KEY: &str = "compiled_type_count";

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
    source: String,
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

/// A compiled schemas file: the property surfaces it compiles and the digest
/// of its bytes, which a catalog records to name the schemas it is valid against.
#[derive(Debug)]
struct CompiledSchemas {
    surfaces: HashMap<String, CompiledPropertySurface>,
    sha256: String,
}

/// The existing catalog, its recorded AWS CLI release, and the compiled
/// schemas it was last valid against, carried across a sync that does not
/// regenerate the catalog.
#[derive(Debug)]
pub struct PreservedAwsCliCatalog {
    catalog_bytes: Vec<u8>,
    aws_cli_version: String,
    derived_against: CompiledSchemas,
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
/// existing manifest, and the existing compiled schemas it was last valid
/// against, so a sync run without an AWS CLI checkout can carry the catalog
/// into the new tree and tell which of its entries the new tree's schemas
/// still support. Returns `None` when no catalog has been generated yet. Fails
/// when the existing compiled schemas are not the ones the catalog records,
/// because a comparison from any other baseline would miss contract changes
/// that happened in between; when the catalog and the manifest disagree on the
/// AWS CLI release; and when the existing tree is inconsistent, because a
/// catalog its own schemas reject has no definition to reconcile from.
pub fn preserve_aws_cli_catalog(generated_dir: &Path) -> anyhow::Result<Option<PreservedAwsCliCatalog>> {
    let path = catalog_path(generated_dir);
    if !path.is_file() {
        return Ok(None);
    }
    let catalog_bytes = fs::read(&path)
        .map_err(|error| anyhow::anyhow!("failed to read existing catalog {}: {error}", path.display()))?;
    let catalog = validate_catalog(&catalog_bytes).map_err(|error| {
        anyhow::anyhow!("existing catalog {} cannot be preserved: {error}; {REGENERATE_REMEDY}", path.display())
    })?;
    let schemas_path = compiled_schemas_path(generated_dir);
    let derived_against = read_compiled_schemas(&schemas_path).map_err(|error| {
        anyhow::anyhow!(
            "existing catalog {} cannot be preserved: {error}; restore the generated inputs the catalog was last \
             reconciled with (compiled schemas with SHA-256 {}) or {REGENERATE_REMEDY}",
            path.display(),
            catalog.source.compiled_schemas_sha256
        )
    })?;
    anyhow::ensure!(
        derived_against.sha256 == catalog.source.compiled_schemas_sha256,
        "existing catalog {} cannot be preserved: it records compiled schemas with SHA-256 {} but {} has SHA-256 {}; \
         restore the generated inputs the catalog was last reconciled with (compiled schemas with the recorded \
         digest) or {REGENERATE_REMEDY}",
        path.display(),
        catalog.source.compiled_schemas_sha256,
        schemas_path.display(),
        derived_against.sha256
    );
    let invalid = invalid_mappings_against(&catalog, &derived_against.surfaces);
    anyhow::ensure!(
        invalid.is_empty(),
        "existing catalog {} cannot be preserved: the existing compiled schemas reject {} mapping(s): {}; \
         {REGENERATE_REMEDY}",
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
    let catalog_aws_cli_version = format!("{AWS_CLI_SOURCE}@{}", catalog.source.aws_cli_version);
    anyhow::ensure!(
        aws_cli_version == catalog_aws_cli_version,
        "existing catalog {} cannot be preserved: it derives from {catalog_aws_cli_version} but {} records {}; pass \
         --aws-cli-root <DIR> so sync can regenerate the catalog and its provenance",
        path.display(),
        manifest_path.display(),
        aws_cli_version
    );
    Ok(Some(PreservedAwsCliCatalog { catalog_bytes, aws_cli_version, derived_against }))
}

/// Write the preserved catalog into `generated_dir/data`, reconciled with the
/// compiled schemas the sync generated there, and record its AWS CLI release
/// in the manifest the sync wrote there. Adapters whose resource type is no
/// longer compiled, mappings the compiled schemas reject, and mappings whose
/// target property states a different contract than in the schemas the catalog
/// was last valid against are dropped, and the catalog then records the
/// digest of the schemas it was reconciled against; a catalog carried across
/// unchanged schemas is written byte-for-byte. Nothing is added or re-derived:
/// only an AWS CLI checkout can do that.
pub fn restore_aws_cli_catalog(generated_dir: &Path, preserved: PreservedAwsCliCatalog) -> anyhow::Result<()> {
    let path = catalog_path(generated_dir);
    let compiled = read_compiled_schemas(&compiled_schemas_path(generated_dir))?;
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
/// `compiled` is the very schemas file the catalog was last valid against
/// (`derived_against`), otherwise the catalog with the entries `compiled`
/// rejects or states a different contract for removed, recording the digest
/// and type count of `compiled`, re-verified and written in the generator's
/// format.
fn reconcile_catalog(
    catalog_bytes: Vec<u8>,
    derived_against: &CompiledSchemas,
    compiled: &CompiledSchemas,
) -> anyhow::Result<Vec<u8>> {
    let mut document: serde_json::Value = serde_json::from_slice(&catalog_bytes)
        .map_err(|error| anyhow::anyhow!("AWS CLI operation catalog is invalid JSON: {error}"))?;
    let dropped = prune_rejected_entries(&mut document, &derived_against.surfaces, &compiled.surfaces)?;
    if dropped.is_empty() && compiled.sha256 == derived_against.sha256 {
        return Ok(catalog_bytes);
    }
    if !dropped.is_empty() {
        warn!(
            "Dropped {} entry(ies) the refreshed compiled schemas reject from the carried AWS CLI operation catalog: \
             {}; pass --aws-cli-root <DIR> to re-derive the catalog",
            dropped.len(),
            dropped.join(", ")
        );
    }
    record_reconciled_schemas(&mut document, compiled)?;
    let reconciled_bytes = serialize_catalog(&document)?;
    let reconciled = validate_catalog(&reconciled_bytes)
        .map_err(|error| anyhow::anyhow!("carried AWS CLI operation catalog is unusable after pruning: {error}"))?;
    let still_invalid = invalid_mappings_against(&reconciled, &compiled.surfaces);
    anyhow::ensure!(
        still_invalid.is_empty(),
        "carried AWS CLI operation catalog still has {} mapping(s) the compiled schemas reject after pruning: {}",
        still_invalid.len(),
        still_invalid.join(", ")
    );
    Ok(reconciled_bytes)
}

/// Point the catalog's `source` block at `compiled`, so the next carry can
/// prove it compares from the schemas this one was reconciled against.
fn record_reconciled_schemas(document: &mut serde_json::Value, compiled: &CompiledSchemas) -> anyhow::Result<()> {
    let source = document
        .get_mut("source")
        .and_then(serde_json::Value::as_object_mut)
        .ok_or_else(|| anyhow::anyhow!("AWS CLI operation catalog has no source object"))?;
    source.insert(COMPILED_SCHEMAS_SHA256_KEY.to_string(), serde_json::Value::from(compiled.sha256.as_str()));
    source.insert(COMPILED_TYPE_COUNT_KEY.to_string(), serde_json::Value::from(compiled.surfaces.len()));
    Ok(())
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
                match carried_mapping_rejection_reason(adapter.phase, mapping, derived_from, schema) {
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

/// Why a carried mapping cannot be kept: the compiled schema rejects its
/// target, the generator would now map its source parameter onto a writable
/// property of the same name instead of the renamed target (create and delete
/// mappings are derived by name; update mappings are curated with explicit
/// targets), or the schema states a different contract for the target than the
/// schema the catalog was last valid against (`derived_from`, absent when that
/// schema did not compile the type at all).
fn carried_mapping_rejection_reason(
    phase: CatalogPhase,
    mapping: &CatalogMapping,
    derived_from: Option<&CompiledPropertySurface>,
    schema: &CompiledPropertySurface,
) -> Option<&'static str> {
    if let Some(reason) = invalid_target_reason(phase, &mapping.target, schema) {
        return Some(reason);
    }
    if phase != CatalogPhase::Update && is_rename_shadowed_by_same_named_property(mapping, schema) {
        return Some("renamed source now has a same-named property");
    }
    let derived_contract = derived_from.and_then(|derived_from| property_contract(derived_from, &mapping.target));
    (derived_contract != property_contract(schema, &mapping.target)).then_some("changed property definition")
}

/// Whether `schema` now has a writable property spelled like the source
/// parameter of a mapping that was generated as a reviewed rename. The
/// generator maps a parameter onto the same-named writable property, case
/// insensitively, before it considers any rename, so such a mapping would no
/// longer be generated as recorded.
fn is_rename_shadowed_by_same_named_property(mapping: &CatalogMapping, schema: &CompiledPropertySurface) -> bool {
    let source = mapping.source.to_lowercase();
    if source == mapping.target.to_lowercase() {
        return false;
    }
    schema
        .properties
        .keys()
        .any(|property| property.to_lowercase() == source && !schema.read_only_properties.contains(property))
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

/// The property the generator maps a tag-map parameter onto when it is a list
/// of Key/Value objects. A keyword outside [`TAG_ITEM_KEYWORDS`] rejects the
/// mapping on the item schema or a `one_of` alternative and skips an `any_of`
/// alternative; a bare `ref_name` to an existing definition is followed, and
/// only the item itself may also state [`TAG_ITEM_ALTERNATIVE_KEYWORDS`].
const TAG_LIST_PROPERTY: &str = "Tags";

/// Keywords the generator lets a tag item schema, and each alternative of it,
/// state.
const TAG_ITEM_KEYWORDS: [&str; 5] = ["additional_properties", "description", "properties", "required", "type"];

/// Keywords holding the alternatives the generator inspects on the tag item
/// itself, each against [`TAG_ITEM_KEYWORDS`] alone.
const TAG_ITEM_ALTERNATIVE_KEYWORDS: [&str; 2] = ["any_of", "one_of"];

/// Contract key under which a tag item schema's keywords the generator does
/// not read as written are recorded, since one can reject the mapping or skip
/// the alternative that states it.
const UNREAD_TAG_ITEM_KEYWORDS_KEY: &str = "unread_keywords";

/// How the generator reads the schema node being projected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ContractScope {
    /// Keyword by keyword, ignoring the ones it does not read.
    Property,
    /// The tag list property, whose items are tag item schemas.
    TagList,
    /// A tag item schema: a keyword the generator does not read rejects the mapping.
    TagItem,
    /// An alternative of a tag item schema: such a keyword, alternatives of its own included, skips an `any_of`
    /// alternative and rejects the mapping on a `one_of` alternative.
    TagItemAlternative,
}

impl ContractScope {
    fn for_property(target: &str) -> Self {
        if target == TAG_LIST_PROPERTY { Self::TagList } else { Self::Property }
    }

    fn for_items(self) -> Self {
        if self == Self::TagList { Self::TagItem } else { Self::Property }
    }

    fn for_alternatives(self) -> Self {
        if self.is_tag_item() { Self::TagItemAlternative } else { self }
    }

    fn is_tag_item(self) -> bool {
        matches!(self, Self::TagItem | Self::TagItemAlternative)
    }

    /// Whether the generator reads `keyword` on a tag item schema in this scope
    /// as written: the keywords in [`TAG_ITEM_KEYWORDS`] with a value of the
    /// shape it reads, and the alternative keywords, as lists, on the item
    /// itself.
    fn reads_tag_item_keyword(self, keyword: &str, value: &serde_json::Value) -> bool {
        if TAG_ITEM_ALTERNATIVE_KEYWORDS.contains(&keyword) {
            return self == Self::TagItem && value.is_array();
        }
        TAG_ITEM_KEYWORDS.contains(&keyword) && is_readable_tag_item_value(keyword, value)
    }
}

/// Whether `value` has the shape the generator reads as the `keyword` of a tag
/// item schema: a `type` name or list of names, a `properties` object, a
/// `required` list of member names, an `additional_properties` boolean; a
/// `description` of any shape. A value it treats as absent, such as `null`, does
/// not.
fn is_readable_tag_item_value(keyword: &str, value: &serde_json::Value) -> bool {
    match keyword {
        "type" => is_type_name_or_list(value),
        "properties" => value.is_object(),
        "required" => value.as_array().is_some_and(|members| members.iter().all(serde_json::Value::is_string)),
        "additional_properties" => value.is_boolean(),
        _ => true,
    }
}

/// The projection of one schema node: what the generator reads from it, and,
/// on a tag item schema, the keywords it states that the generator does not
/// read as written.
#[derive(Debug, Default)]
struct Contract {
    stated: serde_json::Map<String, serde_json::Value>,
    unread_tag_item_keywords: BTreeSet<String>,
}

impl Contract {
    fn is_empty(&self) -> bool {
        self.stated.is_empty() && self.unread_tag_item_keywords.is_empty()
    }

    fn into_value(self) -> serde_json::Value {
        let mut fields = self.stated;
        if !self.unread_tag_item_keywords.is_empty() {
            let unread = self.unread_tag_item_keywords.into_iter().map(serde_json::Value::from).collect();
            fields.insert(UNREAD_TAG_ITEM_KEYWORDS_KEY.to_string(), serde_json::Value::Array(unread));
        }
        serde_json::Value::Object(fields)
    }
}

/// The part of the definition of `target` on `schema` that the catalog
/// generator consumes: the value types as a set, the keywords in
/// [`CONTRACT_VALUE_KEYWORDS`], and the item, member and alternative schemas
/// projected the same way, with every `ref_name` reference replaced by the
/// referenced definition. Keywords the generator never reads (`format`,
/// `description`, ...) and alternatives stating nothing it reads are left out,
/// except on a tag item schema, where a keyword the generator does not read
/// rejects the mapping or skips the alternative and the names of such keywords
/// are recorded, as is every alternative, since the generator counts the
/// alternatives that match and one stating nothing matches; so two definitions
/// project equal only when the generator would derive the same mapping from
/// both. A reference to no definition, or back into one already being resolved,
/// stays the bare name, which both sides of a comparison render identically.
fn property_contract(schema: &CompiledPropertySurface, target: &str) -> Option<serde_json::Value> {
    schema.properties.get(target).map(|node| {
        project_contract(node, &schema.definitions, &mut Vec::new(), ContractScope::for_property(target)).into_value()
    })
}

fn project_contract<'a>(
    node: &'a serde_json::Value,
    definitions: &'a HashMap<String, serde_json::Value>,
    resolving: &mut Vec<&'a str>,
    scope: ContractScope,
) -> Contract {
    let Some(fields) = node.as_object() else {
        return Contract::default();
    };
    let reference = fields.get("ref_name").and_then(serde_json::Value::as_str);
    let resolvable = reference
        .filter(|name| !resolving.contains(name))
        .and_then(|name| definitions.get(name).map(|definition| (name, definition)));
    let mut contract = match resolvable {
        Some((name, definition)) => {
            resolving.push(name);
            let contract = project_contract(definition, definitions, resolving, scope);
            resolving.pop();
            contract
        }
        None => project_stated_fields(fields, reference, definitions, resolving, scope),
    };
    if scope.is_tag_item() {
        contract.unread_tag_item_keywords.extend(unread_tag_item_keywords(fields, scope));
    }
    contract
}

fn project_stated_fields<'a>(
    fields: &'a serde_json::Map<String, serde_json::Value>,
    unresolved_reference: Option<&str>,
    definitions: &'a HashMap<String, serde_json::Value>,
    resolving: &mut Vec<&'a str>,
    scope: ContractScope,
) -> Contract {
    let mut contract = Contract::default();
    if let Some(name) = unresolved_reference {
        contract.stated.insert("ref_name".to_string(), serde_json::Value::from(name));
    }
    if let Some(types) = fields.get("type") {
        contract.stated.insert("type".to_string(), type_set(types));
    }
    for keyword in CONTRACT_VALUE_KEYWORDS {
        if let Some(value) = fields.get(keyword) {
            contract.stated.insert(keyword.to_string(), value.clone());
        }
    }
    if let Some(items) = fields.get("items") {
        let items = project_contract(items, definitions, resolving, scope.for_items());
        if !items.is_empty() {
            contract.stated.insert("items".to_string(), items.into_value());
        }
    }
    if let Some(properties) = fields.get("properties").and_then(serde_json::Value::as_object)
        && !properties.is_empty()
    {
        let members = properties
            .iter()
            .map(|(name, member)| {
                (name.clone(), project_contract(member, definitions, resolving, ContractScope::Property).into_value())
            })
            .collect();
        contract.stated.insert("properties".to_string(), serde_json::Value::Object(members));
    }
    for keyword in TAG_ITEM_ALTERNATIVE_KEYWORDS {
        if let Some(alternatives) = fields.get(keyword).and_then(serde_json::Value::as_array) {
            let alternatives: Vec<serde_json::Value> = alternatives
                .iter()
                .filter_map(|alternative| {
                    if scope.is_tag_item() && !alternative.is_object() {
                        return Some(alternative.clone());
                    }
                    let projected = project_contract(alternative, definitions, resolving, scope.for_alternatives());
                    (scope.is_tag_item() || !projected.is_empty()).then(|| projected.into_value())
                })
                .collect();
            if !alternatives.is_empty() {
                contract.stated.insert(keyword.to_string(), serde_json::Value::Array(alternatives));
            }
        }
    }
    contract
}

/// The keywords a tag item schema states, as written, that the generator does
/// not read in `scope`: a node that references a definition may state nothing
/// else and must name it, any other node only what
/// [`ContractScope::reads_tag_item_keyword`] accepts.
fn unread_tag_item_keywords(
    fields: &serde_json::Map<String, serde_json::Value>,
    scope: ContractScope,
) -> impl Iterator<Item = String> + '_ {
    let references = fields.contains_key("ref_name");
    fields
        .iter()
        .filter(move |(keyword, value)| {
            if references {
                keyword.as_str() != "ref_name" || !value.is_string()
            } else {
                !scope.reads_tag_item_keyword(keyword, value)
            }
        })
        .map(|(keyword, _)| keyword.clone())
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

fn is_type_name_or_list(types: &serde_json::Value) -> bool {
    match types {
        serde_json::Value::String(_) => true,
        serde_json::Value::Array(names) => names.iter().all(serde_json::Value::is_string),
        _ => false,
    }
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
    let invalid = invalid_mappings_against(&catalog, &read_compiled_schemas(&compiled_schemas)?.surfaces);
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
    anyhow::ensure!(
        is_sha256_hex(&catalog.source.compiled_schemas_sha256),
        "AWS CLI operation catalog does not record the SHA-256 of the compiled schemas it is valid against \
         (compiled_schemas_sha256 is {:?}, expected {SHA256_HEX_LENGTH} lower-case hexadecimal digits)",
        catalog.source.compiled_schemas_sha256
    );
    Ok(catalog)
}

fn is_sha256_hex(digest: &str) -> bool {
    digest.len() == SHA256_HEX_LENGTH
        && digest.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn read_compiled_schemas(compiled_schemas_path: &Path) -> anyhow::Result<CompiledSchemas> {
    let bytes = fs::read(compiled_schemas_path).map_err(|error| {
        anyhow::anyhow!("failed to read compiled schemas {}: {error}", compiled_schemas_path.display())
    })?;
    let surfaces = serde_json::from_slice(&bytes).map_err(|error| {
        anyhow::anyhow!("failed to parse compiled schemas {}: {error}", compiled_schemas_path.display())
    })?;
    Ok(CompiledSchemas { surfaces, sha256: sha256_hex(&bytes) })
}

/// Lower-case hexadecimal SHA-256 of `bytes`, as the generator records it.
fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|byte| format!("{byte:02x}")).collect()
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
        "source": {"aws_cli_version": "2.36.43", "botocore_version": "2.0.0", "compiled_schemas_sha256": "0000000000000000000000000000000000000000000000000000000000000000"}
    }"#;
    const UPDATE_CATALOG: &[u8] = br#"{
        "format_version": 1,
        "adapters": [{
            "service": "s3", "operation": "PutBucketTagging", "cfn_type": "AWS::S3::Bucket", "phase": "update",
            "mappings": [{"source": "Bucket", "target": "BucketName"}]
        }],
        "source": {"aws_cli_version": "2.36.43", "compiled_schemas_sha256": "0000000000000000000000000000000000000000000000000000000000000000"}
    }"#;
    const MANIFEST_WITH_OTHER_AWS_CLI_VERSION: &[u8] = br#"{
  "cfn_lint_version": "https://github.com/aws-cloudformation/cfn-lint@1.54.0",
  "resource_schema_version": "https://github.com/aws-cloudformation/resource-provider-enhanced-schemas@2026-08-07T18:20:13Z",
  "aws_cli_version": "https://github.com/aws/aws-cli@2.36.44"
}
"#;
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
  "compiled_schemas_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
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
  "compiled_schemas_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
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
  "compiled_schemas_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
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
  "compiled_schemas_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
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

    /// `compiled` serialized with every object's keys sorted, so equal schemas
    /// serialize to equal bytes and therefore equal digests.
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
        serde_json::to_vec(&with_sorted_keys(serde_json::Value::Object(document)))
            .expect("compiled schema fixture serializes")
    }

    fn with_sorted_keys(value: serde_json::Value) -> serde_json::Value {
        match value {
            serde_json::Value::Object(fields) => {
                let sorted: std::collections::BTreeMap<String, serde_json::Value> =
                    fields.into_iter().map(|(key, value)| (key, with_sorted_keys(value))).collect();
                serde_json::Value::Object(sorted.into_iter().collect())
            }
            serde_json::Value::Array(items) => {
                serde_json::Value::Array(items.into_iter().map(with_sorted_keys).collect())
            }
            scalar => scalar,
        }
    }

    fn digest_of(compiled: &HashMap<String, CompiledPropertySurface>) -> String {
        sha256_hex(&compiled_schemas_json(compiled))
    }

    /// `catalog` recording the digest of `compiled` as the schemas it was generated against.
    fn attesting(catalog: &[u8], compiled: &HashMap<String, CompiledPropertySurface>) -> Vec<u8> {
        String::from_utf8(catalog.to_vec())
            .expect("fixture is UTF-8")
            .replace(
                r#""compiled_schemas_sha256": "0000000000000000000000000000000000000000000000000000000000000000""#,
                &format!(r#""compiled_schemas_sha256": "{}""#, digest_of(compiled)),
            )
            .into_bytes()
    }

    /// `catalog` as the carry writes it after reconciling against `compiled`.
    fn reconciled_against(catalog: &[u8], compiled: &HashMap<String, CompiledPropertySurface>) -> Vec<u8> {
        String::from_utf8(attesting(catalog, compiled))
            .expect("fixture is UTF-8")
            .replace(r#""compiled_type_count": 2"#, &format!(r#""compiled_type_count": {}"#, compiled.len()))
            .into_bytes()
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
        let catalog = br#"{"format_version":2,"adapters":[{"service":"s3","operation":"CreateBucket","phase":"create","cfn_type":"AWS::S3::Bucket"}],"source":{"aws_cli_version":"2.36.43","compiled_schemas_sha256":"0000000000000000000000000000000000000000000000000000000000000000"}}"#;
        let error = validate_catalog(catalog).expect_err("unsupported format must fail");
        assert!(error.to_string().contains("format version 2, expected 1"));
    }

    #[test]
    fn catalog_without_adapters_is_rejected() {
        let catalog =
            br#"{"format_version":1,"adapters":[],"source":{"aws_cli_version":"2.36.43","compiled_schemas_sha256":"0000000000000000000000000000000000000000000000000000000000000000"}}"#;
        let error = validate_catalog(catalog).expect_err("empty adapters must fail");
        assert!(error.to_string().contains("contains no adapters"));
    }

    #[test]
    fn catalog_without_aws_cli_version_is_rejected() {
        let catalog = br#"{"format_version":1,"adapters":[{"service":"s3","operation":"CreateBucket","phase":"create","cfn_type":"AWS::S3::Bucket"}],"source":{"aws_cli_version":" ","compiled_schemas_sha256":"0000000000000000000000000000000000000000000000000000000000000000"}}"#;
        let error = validate_catalog(catalog).expect_err("blank version must fail");
        assert!(error.to_string().contains("does not record the AWS CLI version"));
        let catalog = br#"{"format_version":1,"adapters":[{"service":"s3","operation":"CreateBucket","phase":"create","cfn_type":"AWS::S3::Bucket"}],"source":{"compiled_schemas_sha256":"0000000000000000000000000000000000000000000000000000000000000000"}}"#;
        assert!(validate_catalog(catalog).is_err(), "missing version must fail");
    }

    const CATALOG_WITHOUT_DIGEST: &[u8] = br#"{"format_version":1,"adapters":[{"service":"s3","operation":"CreateBucket","phase":"create","cfn_type":"AWS::S3::Bucket"}],"source":{"aws_cli_version":"2.36.43"}}"#;
    const CATALOG_WITH_BLANK_DIGEST: &[u8] = br#"{"format_version":1,"adapters":[{"service":"s3","operation":"CreateBucket","phase":"create","cfn_type":"AWS::S3::Bucket"}],"source":{"aws_cli_version":"2.36.43","compiled_schemas_sha256":" "}}"#;
    const CATALOG_WITH_MALFORMED_DIGEST: &[u8] = br#"{"format_version":1,"adapters":[{"service":"s3","operation":"CreateBucket","phase":"create","cfn_type":"AWS::S3::Bucket"}],"source":{"aws_cli_version":"2.36.43","compiled_schemas_sha256":"97217D30"}}"#;

    #[test]
    fn catalog_with_missing_blank_or_malformed_compiled_schemas_digest_is_rejected_naming_the_value() {
        for (catalog, recorded) in [
            (CATALOG_WITHOUT_DIGEST, r#""""#),
            (CATALOG_WITH_BLANK_DIGEST, r#"" ""#),
            (CATALOG_WITH_MALFORMED_DIGEST, r#""97217D30""#),
        ] {
            let message = validate_catalog(catalog).expect_err("unusable digest must fail").to_string();
            assert!(message.contains("does not record the SHA-256 of the compiled schemas"), "{message}");
            assert!(message.contains(&format!("compiled_schemas_sha256 is {recorded}")), "{message}");
            assert!(message.contains("64 lower-case hexadecimal digits"), "{message}");
        }
    }

    #[test]
    fn preserving_a_catalog_with_an_unusable_digest_names_the_remedy() {
        let generated = TestDirectory::new("preserve-malformed-digest");
        generated.write_data_file(AWS_CLI_OPERATION_CATALOG_FILE, CATALOG_WITH_MALFORMED_DIGEST);
        generated.write_data_file(SOURCE_VERSIONS_FILE, EXISTING_MANIFEST);
        generated.write_compiled_schemas(&compiled(&["BucketName"], &[], &["BucketName"]));

        let message = preserve_aws_cli_catalog(generated.path()).expect_err("malformed digest must fail").to_string();

        assert!(message.contains("cannot be preserved"), "{message}");
        assert!(message.contains(r#"compiled_schemas_sha256 is "97217D30""#), "{message}");
        assert!(message.contains("--aws-cli-root"), "{message}");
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
    fn preserved_catalog_carries_exact_bytes_recorded_aws_cli_version_and_attested_schemas() {
        let generated = TestDirectory::new("preserve-some");
        let existing = compiled(&["BucketName"], &[], &["BucketName"]);
        let catalog = attesting(VALID_CATALOG, &existing);
        generated.write_data_file(AWS_CLI_OPERATION_CATALOG_FILE, &catalog);
        generated.write_data_file(SOURCE_VERSIONS_FILE, EXISTING_MANIFEST);
        generated.write_compiled_schemas(&existing);

        let preserved = preserve_aws_cli_catalog(generated.path()).expect("valid catalog preserves").expect("exists");

        assert_eq!(preserved.catalog_bytes, catalog);
        assert_eq!(preserved.aws_cli_version, format!("{AWS_CLI_SOURCE}@2.36.43"));
        assert_eq!(preserved.derived_against.surfaces.keys().collect::<Vec<_>>(), vec!["AWS::S3::Bucket"]);
        assert_eq!(preserved.derived_against.sha256, digest_of(&existing));
    }

    #[test]
    fn preserving_a_catalog_whose_manifest_lacks_aws_cli_version_fails_clearly() {
        let generated = TestDirectory::new("preserve-no-provenance");
        let existing = compiled(&["BucketName"], &[], &["BucketName"]);
        generated.write_data_file(AWS_CLI_OPERATION_CATALOG_FILE, &attesting(VALID_CATALOG, &existing));
        generated.write_data_file(SOURCE_VERSIONS_FILE, REFRESHED_SYNC_MANIFEST);
        generated.write_compiled_schemas(&existing);

        let error = preserve_aws_cli_catalog(generated.path()).expect_err("manifest without provenance must fail");

        assert!(error.to_string().contains("does not record aws_cli_version"));
        assert!(error.to_string().contains("--aws-cli-root"));
    }

    #[test]
    fn preserving_a_catalog_whose_manifest_records_another_aws_cli_version_fails_naming_both() {
        let generated = TestDirectory::new("preserve-version-mismatch");
        let existing = compiled(&["BucketName"], &[], &["BucketName"]);
        generated.write_data_file(AWS_CLI_OPERATION_CATALOG_FILE, &attesting(VALID_CATALOG, &existing));
        generated.write_data_file(SOURCE_VERSIONS_FILE, MANIFEST_WITH_OTHER_AWS_CLI_VERSION);
        generated.write_compiled_schemas(&existing);

        let error = preserve_aws_cli_catalog(generated.path()).expect_err("disagreeing versions must fail");

        let message = error.to_string();
        assert!(message.contains("cannot be preserved"), "{message}");
        assert!(message.contains("derives from https://github.com/aws/aws-cli@2.36.43"), "{message}");
        assert!(message.contains("records https://github.com/aws/aws-cli@2.36.44"), "{message}");
        assert!(message.contains("--aws-cli-root"), "{message}");
    }

    #[test]
    fn preserving_a_catalog_whose_recorded_schemas_are_not_the_existing_ones_fails_naming_both_digests() {
        let generated = TestDirectory::new("preserve-digest-mismatch");
        let recorded = compiled(&["BucketName"], &[], &["BucketName"]);
        let existing = compiled(&["BucketName", "ObjectLockEnabled"], &[], &["BucketName"]);
        generated.write_data_file(AWS_CLI_OPERATION_CATALOG_FILE, &attesting(VALID_CATALOG, &recorded));
        generated.write_data_file(SOURCE_VERSIONS_FILE, EXISTING_MANIFEST);
        generated.write_compiled_schemas(&existing);

        let error = preserve_aws_cli_catalog(generated.path()).expect_err("unattested baseline must fail");

        let message = error.to_string();
        assert!(message.contains("cannot be preserved"), "{message}");
        assert!(
            message.contains(&format!("records compiled schemas with SHA-256 {}", digest_of(&recorded))),
            "{message}"
        );
        assert!(message.contains(&format!("has SHA-256 {}", digest_of(&existing))), "{message}");
        assert!(message.contains("restore the generated inputs"), "{message}");
        assert!(message.contains("--aws-cli-root"), "{message}");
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

        let message = preserve_aws_cli_catalog(generated.path()).expect_err("missing schemas must fail").to_string();

        assert!(message.contains("cannot be preserved"), "{message}");
        assert!(message.contains("failed to read compiled schemas"), "{message}");
        assert!(message.contains("restore the generated inputs"), "{message}");
        assert!(message.contains("--aws-cli-root"), "{message}");
    }

    #[test]
    fn preserving_a_catalog_its_own_compiled_schemas_reject_fails_clearly() {
        let generated = TestDirectory::new("preserve-inconsistent");
        let existing = compiled(&["BucketName"], &["BucketName"], &[]);
        generated.write_data_file(AWS_CLI_OPERATION_CATALOG_FILE, &attesting(VALID_CATALOG, &existing));
        generated.write_data_file(SOURCE_VERSIONS_FILE, EXISTING_MANIFEST);
        generated.write_compiled_schemas(&existing);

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
        existing.write_data_file(AWS_CLI_OPERATION_CATALOG_FILE, &attesting(catalog, derived_against));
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
    fn restore_across_unchanged_schemas_writes_exact_catalog_bytes_and_recorded_version_into_refreshed_manifest() {
        let existing = compiled(&["BucketName"], &[], &["BucketName"]);
        let preserved = preserved_catalog("restore-existing", VALID_CATALOG, &existing);
        let staged = staged_tree("restore-staged", &existing);

        restore_aws_cli_catalog(staged.path(), preserved).expect("restore succeeds");

        assert_eq!(
            fs::read(catalog_path(staged.path())).expect("restored catalog is readable"),
            attesting(VALID_CATALOG, &existing)
        );
        assert_refreshed_manifest_records_aws_cli_version(&staged);
    }

    #[test]
    fn restore_keeps_every_entry_and_records_the_refreshed_schemas_when_only_unmapped_properties_change() {
        let preserved =
            preserved_catalog("restore-unmapped-change-existing", GENERATED_CATALOG, &generated_catalog_schemas());
        let mut refreshed = generated_catalog_schemas();
        refreshed.get_mut("AWS::S3::Bucket").expect("fixture compiles AWS::S3::Bucket").properties.insert(
            "VersioningConfiguration".to_string(),
            serde_json::json!({"type": "object", "properties": {"Status": {"enum": ["Enabled", "Suspended"]}}}),
        );
        let staged = staged_tree("restore-unmapped-change-staged", &refreshed);

        restore_aws_cli_catalog(staged.path(), preserved).expect("restore succeeds");

        assert_eq!(
            fs::read(catalog_path(staged.path())).expect("restored catalog is readable"),
            reconciled_against(GENERATED_CATALOG, &refreshed)
        );
        assert_refreshed_manifest_records_aws_cli_version(&staged);
    }

    #[test]
    fn restored_catalog_is_preservable_from_the_tree_it_was_restored_into() {
        let preserved = preserved_catalog("restore-twice-existing", GENERATED_CATALOG, &generated_catalog_schemas());
        let refreshed = with_property_definition(
            generated_catalog_schemas(),
            "ObjectLockEnabled",
            serde_json::json!({"type": "boolean"}),
        );
        let staged = staged_tree("restore-twice-staged", &refreshed);
        restore_aws_cli_catalog(staged.path(), preserved).expect("first restore succeeds");

        let preserved_again =
            preserve_aws_cli_catalog(staged.path()).expect("restored tree is attested").expect("exists");
        let staged_again = staged_tree("restore-twice-staged-again", &refreshed);
        restore_aws_cli_catalog(staged_again.path(), preserved_again).expect("second restore succeeds");

        assert_eq!(
            fs::read(catalog_path(staged_again.path())).expect("restored catalog is readable"),
            reconciled_against(GENERATED_CATALOG_WITHOUT_OBJECT_LOCK_MAPPING, &refreshed)
        );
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
            reconciled_against(GENERATED_CATALOG_WITHOUT_OBJECT_LOCK_MAPPING, &refreshed)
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
            reconciled_against(GENERATED_CATALOG_WITHOUT_OBJECT_LOCK_MAPPING, &refreshed)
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

        assert_eq!(
            fs::read(catalog_path(staged.path())).expect("restored catalog is readable"),
            reconciled_against(GENERATED_CATALOG, &generated_catalog_schemas_with_tag_value_max_length(128))
        );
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
            attesting(GENERATED_CATALOG_WITH_TAGS_MAPPING, &generated_catalog_schemas_with_tag_value_max_length(256))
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
    const SHADOWED_RENAME: Option<&str> = Some("renamed source now has a same-named property");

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

    /// Why a create mapping of the same-named parameter onto `target`, carried from `derived_against`, is
    /// rejected by `refreshed`.
    fn create_mapping_rejection(
        target: &str,
        derived_against: &HashMap<String, CompiledPropertySurface>,
        refreshed: &HashMap<String, CompiledPropertySurface>,
    ) -> Option<&'static str> {
        renamed_create_mapping_rejection(target, target, derived_against, refreshed)
    }

    fn renamed_create_mapping_rejection(
        source: &str,
        target: &str,
        derived_against: &HashMap<String, CompiledPropertySurface>,
        refreshed: &HashMap<String, CompiledPropertySurface>,
    ) -> Option<&'static str> {
        carried_mapping_rejection_reason(
            CatalogPhase::Create,
            &CatalogMapping { source: source.to_string(), target: target.to_string() },
            derived_against.get("AWS::S3::Bucket"),
            refreshed.get("AWS::S3::Bucket").expect("fixture compiles AWS::S3::Bucket"),
        )
    }

    #[test]
    fn a_renamed_mapping_is_rejected_once_a_writable_property_shares_its_source_name() {
        let derived = compiled(&["BucketName"], &[], &[]);
        let with_same_named_writable = compiled(&["BucketName", "bucket"], &[], &[]);
        let with_same_named_read_only = compiled(&["BucketName", "Bucket"], &["Bucket"], &[]);

        assert_eq!(renamed_create_mapping_rejection("Bucket", "BucketName", &derived, &derived), None);
        assert_eq!(
            renamed_create_mapping_rejection("Bucket", "BucketName", &derived, &with_same_named_writable),
            SHADOWED_RENAME
        );
        assert_eq!(
            renamed_create_mapping_rejection("Bucket", "BucketName", &derived, &with_same_named_read_only),
            None
        );
        assert_eq!(renamed_create_mapping_rejection("bucketName", "BucketName", &derived, &derived), None);
        assert_eq!(
            carried_mapping_rejection_reason(
                CatalogPhase::Update,
                &CatalogMapping { source: "Bucket".to_string(), target: "BucketName".to_string() },
                derived.get("AWS::S3::Bucket"),
                with_same_named_writable.get("AWS::S3::Bucket").expect("fixture compiles AWS::S3::Bucket"),
            ),
            None
        );
    }

    /// `AWS::S3::Bucket` compiling `Tags` as `definition`, with a `Tag` definition of Key/Value strings.
    fn tags_defined_as(definition: serde_json::Value) -> HashMap<String, CompiledPropertySurface> {
        with_definition(
            with_property_definition(compiled(&["Tags"], &[], &[]), "Tags", definition),
            "Tag",
            serde_json::json!({
                "type": "object",
                "properties": {"Key": {"type": "string"}, "Value": {"type": "string"}},
                "required": ["Key", "Value"]
            }),
        )
    }

    /// `AWS::S3::Bucket` compiling `Tags` as a list of `Tag` items defined as `item`.
    fn tag_items_defined_as(item: serde_json::Value) -> HashMap<String, CompiledPropertySurface> {
        with_definition(
            with_property_definition(
                compiled(&["Tags"], &[], &[]),
                "Tags",
                serde_json::json!({"type": "array", "items": {"ref_name": "Tag"}}),
            ),
            "Tag",
            item,
        )
    }

    const TAG_LIST: &str = r#"{"type": "array", "items": {"ref_name": "Tag"}}"#;
    const TAG_MAP: &str =
        r#"{"type": "object", "additional_properties": false, "pattern_properties": {"^.+$": {"type": "string"}}}"#;

    fn json(text: &str) -> serde_json::Value {
        serde_json::from_str(text).expect("fixture is valid JSON")
    }

    #[test]
    fn a_tags_property_switching_between_a_list_and_a_map_changes_its_contract() {
        assert_eq!(
            create_mapping_rejection("Tags", &tags_defined_as(json(TAG_LIST)), &tags_defined_as(json(TAG_MAP))),
            CHANGED_PROPERTY_DEFINITION
        );
        assert_eq!(
            create_mapping_rejection("Tags", &tags_defined_as(json(TAG_MAP)), &tags_defined_as(json(TAG_LIST))),
            CHANGED_PROPERTY_DEFINITION
        );
        assert_eq!(
            create_mapping_rejection("Tags", &tags_defined_as(json(TAG_LIST)), &tags_defined_as(json(TAG_LIST))),
            None
        );
    }

    #[test]
    fn a_changed_tag_definition_changes_the_tags_contract() {
        let key_value_required = tag_items_defined_as(serde_json::json!({
            "type": "object",
            "properties": {"Key": {"type": "string"}, "Value": {"type": "string"}},
            "required": ["Key", "Value"]
        }));
        let key_only_required = tag_items_defined_as(serde_json::json!({
            "type": "object",
            "properties": {"Key": {"type": "string"}, "Value": {"type": "string"}},
            "required": ["Key"]
        }));
        let renamed_value_member = tag_items_defined_as(serde_json::json!({
            "type": "object",
            "properties": {"Key": {"type": "string"}, "TagValue": {"type": "string"}},
            "required": ["Key", "TagValue"]
        }));
        let closed_members = tag_items_defined_as(serde_json::json!({
            "type": "object",
            "properties": {"Key": {"type": "string"}, "Value": {"type": "string"}},
            "required": ["Key", "Value"],
            "additional_properties": false
        }));

        assert_eq!(
            create_mapping_rejection("Tags", &key_value_required, &key_only_required),
            CHANGED_PROPERTY_DEFINITION
        );
        assert_eq!(
            create_mapping_rejection("Tags", &key_value_required, &renamed_value_member),
            CHANGED_PROPERTY_DEFINITION
        );
        assert_eq!(create_mapping_rejection("Tags", &key_value_required, &closed_members), CHANGED_PROPERTY_DEFINITION);
    }

    #[test]
    fn a_tag_item_stating_a_keyword_the_generator_does_not_read_changes_the_tags_contract() {
        let plain_items = || {
            tag_items_defined_as(serde_json::json!({
                "type": "object",
                "properties": {"Key": {"type": "string"}, "Value": {"type": "string"}}
            }))
        };
        let plain = plain_items();
        let with_insertion_order = tag_items_defined_as(serde_json::json!({
            "type": "object",
            "insertion_order": false,
            "properties": {"Key": {"type": "string"}, "Value": {"type": "string"}}
        }));
        let with_description = tag_items_defined_as(serde_json::json!({
            "type": "object",
            "description": "A key-value pair",
            "properties": {"Key": {"type": "string"}, "Value": {"type": "string"}}
        }));
        let referenced_with_sibling_keyword = with_property_definition(
            plain_items(),
            "Tags",
            serde_json::json!({"type": "array", "items": {"ref_name": "Tag", "description": "a tag"}}),
        );

        assert_eq!(create_mapping_rejection("Tags", &plain, &with_insertion_order), CHANGED_PROPERTY_DEFINITION);
        assert_eq!(create_mapping_rejection("Tags", &plain, &with_description), None);
        assert_eq!(
            create_mapping_rejection("Tags", &plain, &referenced_with_sibling_keyword),
            CHANGED_PROPERTY_DEFINITION
        );
    }

    /// A Key/Value tag item stating `extra` beside its members.
    fn key_value_tag_item_with(extra: serde_json::Value) -> HashMap<String, CompiledPropertySurface> {
        let mut item = serde_json::json!({
            "type": "object",
            "properties": {"Key": {"type": "string"}, "Value": {"type": "string"}}
        });
        item.as_object_mut().expect("object").extend(extra.as_object().expect("object").clone());
        tag_items_defined_as(item)
    }

    #[test]
    fn the_number_of_one_of_alternatives_of_a_tag_item_is_part_of_the_tags_contract() {
        let plain = key_value_tag_item_with(serde_json::json!({}));
        let two_described = key_value_tag_item_with(serde_json::json!({
            "one_of": [{"description": "a"}, {"description": "b"}]
        }));
        let two_empty = key_value_tag_item_with(serde_json::json!({"one_of": [{}, {}]}));
        let one_real = key_value_tag_item_with(serde_json::json!({
            "one_of": [{"properties": {"Key": {"type": "string"}}}]
        }));
        let one_real_and_one_described = key_value_tag_item_with(serde_json::json!({
            "one_of": [{"properties": {"Key": {"type": "string"}}}, {"description": "b"}]
        }));

        assert_eq!(create_mapping_rejection("Tags", &plain, &two_described), CHANGED_PROPERTY_DEFINITION);
        assert_eq!(create_mapping_rejection("Tags", &plain, &two_empty), CHANGED_PROPERTY_DEFINITION);
        assert_eq!(
            create_mapping_rejection("Tags", &one_real, &one_real_and_one_described),
            CHANGED_PROPERTY_DEFINITION
        );
        assert_eq!(create_mapping_rejection("Tags", &two_described, &two_empty), None);
    }

    #[test]
    fn an_any_of_whose_alternatives_project_empty_is_part_of_the_tags_contract() {
        let plain = key_value_tag_item_with(serde_json::json!({}));
        let unresolvable_alternative = key_value_tag_item_with(serde_json::json!({
            "any_of": [{"ref_name": "Missing"}]
        }));
        let empty_alternative = key_value_tag_item_with(serde_json::json!({"any_of": [{}]}));

        let non_object_alternative = key_value_tag_item_with(serde_json::json!({"any_of": [1]}));

        assert_eq!(create_mapping_rejection("Tags", &plain, &unresolvable_alternative), CHANGED_PROPERTY_DEFINITION);
        assert_eq!(
            create_mapping_rejection("Tags", &empty_alternative, &unresolvable_alternative),
            CHANGED_PROPERTY_DEFINITION
        );
        assert_eq!(
            create_mapping_rejection("Tags", &empty_alternative, &non_object_alternative),
            CHANGED_PROPERTY_DEFINITION
        );
    }

    #[test]
    fn every_any_of_alternative_of_a_tag_item_is_part_of_the_tags_contract() {
        let empty_beside_non_matching = key_value_tag_item_with(serde_json::json!({
            "any_of": [{}, {"type": "string"}]
        }));
        let non_matching_alone = key_value_tag_item_with(serde_json::json!({"any_of": [{"type": "string"}]}));
        let empty_alone = key_value_tag_item_with(serde_json::json!({"any_of": [{}]}));
        let reference_that_is_not_a_name = key_value_tag_item_with(serde_json::json!({
            "any_of": [{"ref_name": null}]
        }));
        let plain = key_value_tag_item_with(serde_json::json!({}));
        let described_alone = key_value_tag_item_with(serde_json::json!({"any_of": [{"description": "d"}]}));

        assert_eq!(
            create_mapping_rejection("Tags", &empty_beside_non_matching, &non_matching_alone),
            CHANGED_PROPERTY_DEFINITION
        );
        assert_eq!(
            create_mapping_rejection("Tags", &empty_alone, &reference_that_is_not_a_name),
            CHANGED_PROPERTY_DEFINITION
        );
        assert_eq!(create_mapping_rejection("Tags", &plain, &described_alone), CHANGED_PROPERTY_DEFINITION);
        assert_eq!(create_mapping_rejection("Tags", &empty_alone, &empty_alone), None);
    }

    #[test]
    fn a_tag_item_referencing_a_missing_or_cyclic_definition_changes_the_tags_contract() {
        let resolved = key_value_tag_item_with(serde_json::json!({}));
        let mut missing = key_value_tag_item_with(serde_json::json!({}));
        missing.get_mut("AWS::S3::Bucket").expect("fixture").definitions.remove("Tag");
        let cyclic = with_definition(
            key_value_tag_item_with(serde_json::json!({})),
            "Tag",
            serde_json::json!({"ref_name": "Tag"}),
        );

        assert_eq!(create_mapping_rejection("Tags", &resolved, &missing), CHANGED_PROPERTY_DEFINITION);
        assert_eq!(create_mapping_rejection("Tags", &resolved, &cyclic), CHANGED_PROPERTY_DEFINITION);
    }

    #[test]
    fn tag_item_keywords_the_generator_cannot_read_as_written_change_the_tags_contract() {
        let members_in_alternative = key_value_tag_item_with(serde_json::json!({}));
        let members_in_alternative = with_definition(
            members_in_alternative,
            "Tag",
            serde_json::json!({
                "type": "object",
                "any_of": [{"properties": {"Key": {"type": "string"}, "Value": {"type": "string"}}}]
            }),
        );
        let properties_not_an_object = with_definition(
            key_value_tag_item_with(serde_json::json!({})),
            "Tag",
            serde_json::json!({
                "type": "object",
                "properties": "Key",
                "any_of": [{"properties": {"Key": {"type": "string"}, "Value": {"type": "string"}}}]
            }),
        );
        let plain = key_value_tag_item_with(serde_json::json!({}));
        let any_of_not_a_list = key_value_tag_item_with(serde_json::json!({"any_of": {"type": "object"}}));
        let required_not_a_list_of_names = key_value_tag_item_with(serde_json::json!({"required": ["Key", 1]}));

        assert_eq!(
            create_mapping_rejection("Tags", &members_in_alternative, &properties_not_an_object),
            CHANGED_PROPERTY_DEFINITION
        );
        assert_eq!(create_mapping_rejection("Tags", &plain, &any_of_not_a_list), CHANGED_PROPERTY_DEFINITION);
        assert_eq!(
            create_mapping_rejection("Tags", &plain, &required_not_a_list_of_names),
            CHANGED_PROPERTY_DEFINITION
        );
    }

    #[test]
    fn a_tag_item_alternative_stating_alternatives_of_its_own_changes_the_tags_contract() {
        let plain = key_value_tag_item_with(serde_json::json!({}));
        let nested_any_of = key_value_tag_item_with(serde_json::json!({
            "one_of": [{"any_of": [{"description": "d"}]}]
        }));
        let nested_one_of = key_value_tag_item_with(serde_json::json!({
            "any_of": [{"one_of": [{"description": "d"}]}]
        }));
        let described_alternative = key_value_tag_item_with(serde_json::json!({
            "any_of": [{"description": "d"}]
        }));

        assert_eq!(create_mapping_rejection("Tags", &plain, &nested_any_of), CHANGED_PROPERTY_DEFINITION);
        assert_eq!(create_mapping_rejection("Tags", &plain, &nested_one_of), CHANGED_PROPERTY_DEFINITION);
        assert_eq!(
            create_mapping_rejection("Tags", &described_alternative, &nested_one_of),
            CHANGED_PROPERTY_DEFINITION
        );
    }

    #[test]
    fn a_tag_item_type_that_is_not_a_list_of_type_names_changes_the_tags_contract() {
        let typed = |item_type: serde_json::Value| {
            tag_items_defined_as(serde_json::json!({
                "type": item_type,
                "properties": {"Key": {"type": "string"}, "Value": {"type": "string"}}
            }))
        };
        let object = typed(serde_json::json!(["object"]));

        assert_eq!(
            create_mapping_rejection("Tags", &object, &typed(serde_json::json!(["object", 1]))),
            CHANGED_PROPERTY_DEFINITION
        );
        assert_eq!(create_mapping_rejection("Tags", &object, &typed(serde_json::json!("object"))), None);
    }

    #[test]
    fn a_non_string_type_member_outside_a_tag_item_does_not_change_a_property_contract() {
        assert_eq!(
            create_mapping_rejection(
                "BucketName",
                &bucket_name_defined_as(serde_json::json!({"type": ["string"]})),
                &bucket_name_defined_as(serde_json::json!({"type": ["string", 1]}))
            ),
            None
        );
    }

    #[test]
    fn a_tags_property_that_moved_became_read_only_or_was_removed_is_rejected() {
        let derived = tags_defined_as(json(TAG_LIST));
        let moved = with_definition(
            with_property_definition(compiled(&["TagList"], &[], &[]), "TagList", json(TAG_LIST)),
            "Tag",
            serde_json::json!({"type": "object"}),
        );
        let read_only = {
            let mut schemas = tags_defined_as(json(TAG_LIST));
            schemas.get_mut("AWS::S3::Bucket").expect("fixture").read_only_properties.insert("Tags".to_string());
            schemas
        };

        assert_eq!(create_mapping_rejection("Tags", &derived, &moved), Some("missing property"));
        assert_eq!(create_mapping_rejection("Tags", &derived, &read_only), Some("read-only property"));
        assert_eq!(create_mapping_rejection("Tags", &derived, &compiled(&[], &[], &[])), Some("missing property"));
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
    fn restore_keeps_every_mapping_when_only_formats_change() {
        let preserved =
            preserved_catalog("restore-format-change-existing", GENERATED_CATALOG, &generated_catalog_schemas());
        let refreshed = with_property_definition(
            generated_catalog_schemas(),
            "BucketName",
            serde_json::json!({"format": "AWS::S3::Bucket.Name"}),
        );
        let staged = staged_tree("restore-format-change-staged", &refreshed);

        restore_aws_cli_catalog(staged.path(), preserved).expect("restore succeeds");

        assert_eq!(
            fs::read(catalog_path(staged.path())).expect("restored catalog is readable"),
            reconciled_against(GENERATED_CATALOG, &refreshed)
        );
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
            reconciled_against(GENERATED_CATALOG_WITHOUT_BUCKET_POLICY_ADAPTER, &refreshed)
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

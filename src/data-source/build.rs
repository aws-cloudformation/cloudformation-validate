// The grammar's evaluator-facing API is unused here: the build only compiles
// fragments to accept or reject them.
#[allow(dead_code)]
#[path = "src/extension_grammar.rs"]
mod extension_grammar;
#[path = "src/rule_data.rs"]
mod rule_data;
#[path = "src/source_versions.rs"]
mod source_versions;

use sha2::{Digest, Sha256};
use source_versions::{SOURCE_VERSIONS_FILE, SourceVersions};
use std::env;
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};

/// File name of the reviewed ownership decisions in the handwritten directory.
const OWNERSHIP_DECISIONS_FILE: &str = "extension_ownership_decisions.json";

/// File name of the ownership plan the maintenance sync certifies in the
/// generated data directory; the only ownership input the shipped applications
/// are derived from.
const EXTENSION_OWNERSHIP_PLAN_FILE: &str = "extension_ownership.json";

/// All data files are minified, zstd-compressed (level 9), and embedded as
/// `pub static NAME_BYTES: LazyLock<Vec<u8>>` - decompressed lazily on first access.
const GENERATED_JSON: &[(&str, &str)] = &[
    ("schema-validator/compiled_schemas.json", "COMPILED_SCHEMAS"),
    ("schema-validator/ref_types.json", "REF_TYPES"),
    ("schema-validator/region_enums.json", "REGION_ENUMS"),
    ("data/resource_lifecycle.json", "RESOURCE_LIFECYCLE"),
    ("data/lambda_runtimes.json", "LAMBDA_RUNTIMES"),
    ("data/schema_metadata.json", "SCHEMA_METADATA"),
    ("data/iam_action_resource_patterns.json", "IAM_ACTION_RESOURCE_PATTERNS"),
    ("data/region_resource_types.json", "REGION_RESOURCE_TYPES"),
    ("data/primary_identifiers.json", "PRIMARY_IDENTIFIERS"),
    ("data/getatt_attributes.json", "GETATT_ATTRIBUTES"),
    ("data/known_resource_types.json", "KNOWN_RESOURCE_TYPES"),
    ("data/stateful_resource_types.json", "STATEFUL_RESOURCE_TYPES"),
    ("data/aws_cli_operation_catalog.json", "AWS_CLI_OPERATION_CATALOG"),
    ("data/retention_period_requirements.json", "RETENTION_PERIOD_REQUIREMENTS"),
    ("data/codepipeline_action_artifact_counts.json", "CODEPIPELINE_ACTION_ARTIFACT_COUNTS"),
    ("data/aws_rds_dbinstance_dbinstanceclass_enum.json", "AWS_RDS_DBINSTANCE_DBINSTANCECLASS_ENUM"),
    ("data/aws_ec2_instance_instancetype_enum.json", "AWS_EC2_INSTANCE_INSTANCETYPE_ENUM"),
    (
        "data/aws_emr_cluster_instancetypeconfig_instancetype_enum.json",
        "AWS_EMR_CLUSTER_INSTANCETYPECONFIG_INSTANCETYPE_ENUM",
    ),
    ("data/aws_gamelift_fleet_ec2instancetype_enum.json", "AWS_GAMELIFT_FLEET_EC2INSTANCETYPE_ENUM"),
    ("data/aws_appstream_fleet_instancetype_enum.json", "AWS_APPSTREAM_FLEET_INSTANCETYPE_ENUM"),
    ("data/aws_dax_cluster_nodetype_enum.json", "AWS_DAX_CLUSTER_NODETYPE_ENUM"),
    ("data/aws_docdb_dbinstance_dbinstanceclass_enum.json", "AWS_DOCDB_DBINSTANCE_DBINSTANCECLASS_ENUM"),
    ("data/aws_elasticache_cachecluster_cachenodetype_enum.json", "AWS_ELASTICACHE_CACHECLUSTER_CACHENODETYPE_ENUM"),
    (
        "data/aws_managedblockchain_node_nodeconfiguration_instancetype_enum.json",
        "AWS_MANAGEDBLOCKCHAIN_NODE_NODECONFIGURATION_INSTANCETYPE_ENUM",
    ),
    ("data/aws_neptune_dbinstance_dbinstanceclass_enum.json", "AWS_NEPTUNE_DBINSTANCE_DBINSTANCECLASS_ENUM"),
    ("data/aws_rds_dbcluster_dbclusterinstanceclass_enum.json", "AWS_RDS_DBCLUSTER_DBCLUSTERINSTANCECLASS_ENUM"),
    ("data/aws_rds_dbinstance_db_instance_class.json", "AWS_RDS_DBINSTANCE_DB_INSTANCE_CLASS"),
    ("data/aws_redshift_cluster_nodetype_enum.json", "AWS_REDSHIFT_CLUSTER_NODETYPE_ENUM"),
    ("data/aws_amazonmq_broker_instancetype_enum.json", "AWS_AMAZONMQ_BROKER_INSTANCETYPE_ENUM"),
    ("data/aws_sagemaker_processing_instancetype_enum.json", "AWS_SAGEMAKER_PROCESSING_INSTANCETYPE_ENUM"),
    ("data/aws_sagemaker_hosting_instancetype_enum.json", "AWS_SAGEMAKER_HOSTING_INSTANCETYPE_ENUM"),
    ("data/aws_sagemaker_transform_instancetype_enum.json", "AWS_SAGEMAKER_TRANSFORM_INSTANCETYPE_ENUM"),
    ("data/aws_sagemaker_cluster_instancetype_enum.json", "AWS_SAGEMAKER_CLUSTER_INSTANCETYPE_ENUM"),
    (
        "data/aws_elasticsearch_domain_elasticsearchclusterconfig_instancetype_enum.json",
        "AWS_ELASTICSEARCH_DOMAIN_ELASTICSEARCHCLUSTERCONFIG_INSTANCETYPE_ENUM",
    ),
    (
        "data/aws_opensearchservice_domain_clusterconfig_instancetype_enum.json",
        "AWS_OPENSEARCHSERVICE_DOMAIN_CLUSTERCONFIG_INSTANCETYPE_ENUM",
    ),
];

/// Handwritten JSON data files (from data-source/handwritten/). These have no
/// faithful cfn-lint source: deprecated_resource_types and sensitive_ports are
/// engine-specific, getatt_return_type_overrides corrects CloudFormation's
/// GetAtt stringification (consumed at generate time, and embedded so runtime
/// overlay-derived GetAtt/Ref metadata preserves the same corrections), and
/// metadata_context_schema is the Metadata Context schema v1 published in the
/// CloudFormation template reference.
const HANDWRITTEN_JSON: &[(&str, &str)] = &[
    ("deprecated_resource_types", "DEPRECATED_RESOURCE_TYPES"),
    ("sensitive_ports", "SENSITIVE_PORTS"),
    ("secretsmanager_arn_fields", "SECRETSMANAGER_ARN_FIELDS"),
    ("getatt_return_type_overrides", "GETATT_RETURN_TYPE_OVERRIDES"),
    ("metadata_context_schema", "METADATA_CONTEXT_SCHEMA"),
];

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());

    let generated_dir = manifest_dir.join("generated");
    let generated_data_dir = generated_dir.join("data");
    let generated_sv_dir = generated_dir.join("schema-validator");
    let generated_cel_dir = generated_dir.join("cel-rules");
    let handwritten_dir = manifest_dir.join("handwritten");

    for dir in [&generated_data_dir, &generated_sv_dir, &generated_cel_dir, &handwritten_dir] {
        println!("cargo:rerun-if-changed={}", dir.display());
    }

    let mut code = String::new();

    let source_versions_path = generated_data_dir.join(SOURCE_VERSIONS_FILE);
    println!("cargo:rerun-if-changed={}", source_versions_path.display());
    require_file(&source_versions_path, "data source provenance");
    let source_versions = SourceVersions::read(&source_versions_path)
        .unwrap_or_else(|error| panic!("failed to load required data source versions: {error}"));
    emit_version("CFN_LINT_VERSION", &source_versions.cfn_lint_version, &mut code);
    emit_version("RESOURCE_SCHEMA_VERSION", &source_versions.resource_schema_version, &mut code);
    emit_optional_version("AWS_CLI_VERSION", source_versions.aws_cli_version.as_deref(), &mut code);

    for (relative_path, const_name) in GENERATED_JSON {
        let path = generated_dir.join(relative_path);
        require_file(&path, "generated JSON data");
        embed_minified_json(&path, const_name, &out_dir, &mut code);
    }

    let extensions_path = generated_sv_dir.join("extensions.json");
    let extensions: serde_json::Value = serde_json::from_slice(&fs::read(&extensions_path).unwrap_or_else(|error| {
        panic!("failed to read synced extensions from {}: {error}", extensions_path.display())
    }))
    .unwrap_or_else(|error| panic!("failed to parse synced extensions from {}: {error}", extensions_path.display()));
    let rule_data = rule_data::derive_from_extensions(&extensions)
        .unwrap_or_else(|error| panic!("failed to derive rule data from synced extensions: {error}"));
    let rule_data_path = out_dir.join("rule_data.json");
    fs::write(&rule_data_path, serde_json::to_vec(&rule_data).expect("derived rule data should serialize"))
        .unwrap_or_else(|error| panic!("failed to write derived rule data to {}: {error}", rule_data_path.display()));
    embed_minified_json(&rule_data_path, "RULE_DATA", &out_dir, &mut code);

    let decisions_path = handwritten_dir.join(OWNERSHIP_DECISIONS_FILE);
    require_file(&decisions_path, "reviewed extension ownership decisions");
    let decisions = read_ownership_document(&decisions_path, "reviewed extension ownership decisions");
    let plan_path = generated_data_dir.join(EXTENSION_OWNERSHIP_PLAN_FILE);
    require_file(&plan_path, "certified extension ownership plan");
    let plan = read_ownership_document(&plan_path, "certified extension ownership plan");
    if let Err(error) = extension_grammar::verify_decisions_match_certified_plan(&decisions, &plan) {
        // Only the maintenance sync can re-certify an edited decision, and it is an
        // example of this crate, so the build it needs must get past this check;
        // every build without the maintenance feature refuses to ship the edit.
        if env::var_os("CARGO_FEATURE_MAINTENANCE").is_some() {
            println!("cargo:warning=the extension ownership decisions are not certified: {error}");
        } else {
            panic!("the extension ownership decisions are not certified: {error}");
        }
    }
    let extension_applications = extension_grammar::derive_extension_applications(&extensions, &plan, sha256_hex)
        .unwrap_or_else(|error| panic!("failed to derive extension applications: {error}"));
    let extension_applications_path = out_dir.join("extension_applications.json");
    fs::write(
        &extension_applications_path,
        serde_json::to_vec(&extension_applications).expect("derived extension applications should serialize"),
    )
    .unwrap_or_else(|error| {
        panic!("failed to write derived extension applications to {}: {error}", extension_applications_path.display())
    });
    embed_minified_json(&extension_applications_path, "EXTENSION_APPLICATIONS", &out_dir, &mut code);

    // Validate the rule_tables document at build time (fail-fast on schema drift or invalid paths).
    // The generated rule-table artifact is mandatory — a missing file or empty `{}` stub is a build
    // error because downstream engines cannot function without this data.
    // Then normalize the outer key from source-specific naming to `rule_tables` for engine consumption.
    {
        let rule_tables_path = generated_data_dir.join("cfnlint_rule_tables.json");
        let rule_tables_bytes = fs::read(&rule_tables_path).unwrap_or_else(|error| {
            panic!(
                "required generated rule tables are missing from {}: {error}. Run the sync pipeline before building.",
                rule_tables_path.display()
            )
        });
        let trimmed = String::from_utf8_lossy(&rule_tables_bytes);
        if trimmed.trim() == "{}" {
            panic!(
                "cfnlint_rule_tables.json is an empty stub ({{}}). \
                 This artifact is mandatory — run the sync pipeline to populate it before building."
            );
        }
        let doc: rule_data::RuleTablesDocument = serde_json::from_slice(&rule_tables_bytes)
            .unwrap_or_else(|error| panic!("rule tables JSON failed typed deserialization: {error}"));
        rule_data::RuleTables::validate(doc.cfnlint_rule_tables)
            .unwrap_or_else(|error| panic!("rule tables validation failed: {error}"));
        // Normalize: re-key the outer wrapper from the source-specific name to `rule_tables`.
        let raw_value: serde_json::Value = serde_json::from_slice(&rule_tables_bytes)
            .unwrap_or_else(|error| panic!("rule tables JSON parse failed: {error}"));
        let inner = raw_value
            .get("cfnlint_rule_tables")
            .cloned()
            .unwrap_or_else(|| panic!("cfnlint_rule_tables.json missing required top-level key 'cfnlint_rule_tables'"));
        let normalized = serde_json::json!({ "rule_tables": inner });
        let normalized_path = out_dir.join("rule_tables.json");
        fs::write(&normalized_path, serde_json::to_vec(&normalized).expect("normalized rule tables should serialize"))
            .unwrap_or_else(|error| {
                panic!("failed to write normalized rule tables to {}: {error}", normalized_path.display())
            });
        embed_minified_json(&normalized_path, "RULE_TABLES", &out_dir, &mut code);
    }

    for (filename, const_name) in HANDWRITTEN_JSON {
        let path = handwritten_dir.join(format!("{filename}.json"));
        require_file(&path, "handwritten JSON data");
        embed_minified_json(&path, const_name, &out_dir, &mut code);
    }

    // The generated CEL rules document is required even when its rules array is empty.
    let cel_rules_path = generated_cel_dir.join("generated_rules.json");
    require_file(&cel_rules_path, "generated CEL rules");
    embed_minified_json(&cel_rules_path, "GENERATED_RULES", &out_dir, &mut code);

    code.push_str(
        "\n/// Force-decompress every embedded data LazyLock. Safe to call multiple times (no-op after first).\n",
    );
    code.push_str("pub fn warm_all() {\n");
    for (_filename, const_name) in GENERATED_JSON.iter().chain(HANDWRITTEN_JSON.iter()) {
        code.push_str(&format!("    let _ = &*{}_BYTES;\n", const_name));
    }
    code.push_str("    let _ = &*RULE_DATA_BYTES;\n");
    code.push_str("    let _ = &*EXTENSION_APPLICATIONS_BYTES;\n");
    code.push_str("    let _ = &*RULE_TABLES_BYTES;\n");
    code.push_str("    let _ = &*GENERATED_RULES_BYTES;\n");
    code.push_str("}\n");

    fs::write(out_dir.join("embedded_data.rs"), code).unwrap();
}

fn emit_version(const_name: &str, version: &str, code: &mut String) {
    code.push_str(&format!("pub const {const_name}: &str = {version:?};\n"));
}

/// A provenance entry that a later maintenance step may not have recorded yet.
fn emit_optional_version(const_name: &str, version: Option<&str>, code: &mut String) {
    let literal = match version {
        Some(version) => format!("Some({version:?})"),
        None => "None".to_string(),
    };
    code.push_str(&format!("pub const {const_name}: Option<&str> = {literal};\n"));
}

fn require_file(path: &Path, label: &str) {
    if !path.is_file() {
        panic!("missing required {label}: {}", path.display());
    }
}

fn read_ownership_document(path: &Path, label: &str) -> serde_json::Value {
    let text = fs::read_to_string(path)
        .unwrap_or_else(|error| panic!("failed to read {label} from {}: {error}", path.display()));
    extension_grammar::reject_repeated_members(&text)
        .unwrap_or_else(|error| panic!("failed to parse {label} from {}: {error}", path.display()));
    serde_json::from_str(&text)
        .unwrap_or_else(|error| panic!("failed to parse {label} from {}: {error}", path.display()))
}

/// Lowercase hex, the spelling the reviewed decisions record.
fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Minify JSON, compress with zstd level 9, and embed as
/// `pub static NAME_BYTES: LazyLock<Vec<u8>>` that lazily decompresses on first access.
/// Uses `ruzstd` (pure-Rust decoder) at runtime to keep WASM builds portable.
fn embed_minified_json(path: &Path, const_name: &str, out_dir: &Path, code: &mut String) {
    let raw = fs::read_to_string(path)
        .unwrap_or_else(|error| panic!("failed to read required JSON document {}: {error}", path.display()));
    let value: serde_json::Value = serde_json::from_str(&raw)
        .unwrap_or_else(|error| panic!("failed to parse required JSON document {}: {error}", path.display()));
    let object =
        value.as_object().unwrap_or_else(|| panic!("required JSON document must be an object: {}", path.display()));
    if object.is_empty() {
        panic!("required JSON document must not be empty: {}", path.display());
    }
    let minified = serde_json::to_vec(&value).unwrap();
    // Preallocating the known payload length avoids geometric growth for the
    // embedded artifacts without changing decoding semantics.
    let uncompressed_len = minified.len();
    let compressed = zstd::encode_all(Cursor::new(&minified), 9).unwrap();

    let bin_path = out_dir.join(format!("{}.json.zst", const_name.to_lowercase()));
    fs::write(&bin_path, &compressed).unwrap();

    code.push_str(&format!(
        "pub static {const_name}_BYTES: std::sync::LazyLock<Vec<u8>> = std::sync::LazyLock::new(|| {{\n    \
             const COMPRESSED: &[u8] = include_bytes!({:?});\n    \
             let mut decoder = ruzstd::decoding::StreamingDecoder::new(COMPRESSED)\n        \
                 .expect(\"zstd stream init {const_name}\");\n    \
             let mut out = Vec::with_capacity({uncompressed_len});\n    \
             std::io::Read::read_to_end(&mut decoder, &mut out).expect(\"zstd decode {const_name}\");\n    \
             out\n\
         }});\n",
        bin_path.display().to_string(),
    ));
}

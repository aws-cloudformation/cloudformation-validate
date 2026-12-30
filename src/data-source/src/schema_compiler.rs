//! Shared CloudFormation resource-provider schema model and the raw-JSON →
//! compiled-schema transform.
//!
//! This is the single source of truth for turning a raw CloudFormation registry
//! schema (`$ref`, `type`, `enum`, `/properties/...` paths, `allOf`+`if`, …) into
//! the compiled representation that the schema validator consumes.
//!
//! - At **build time**, `codegen_schema_validator` compiles every bundled schema
//!   with [`compile_schema`] and serializes the results to `compiled_schemas.json`
//!   (embedded into the binary). `BTreeMap` fields make that output deterministic.
//! - At **run time**, the `schema-validator` crate applies additional/overlay
//!   schemas by calling [`compile_schema`] and converting the result into its own
//!   runtime schema type. Routing overlays through this exact function guarantees
//!   the *transform* is the same one bundled schemas go through.
//!
//! The transform is shared; the **input** is not. Bundled schemas are compiled
//! from the build pipeline's patched archive, which adds keywords the raw registry
//! does not carry (case-insensitive enums, `requiredOr`/`requiredXor`,
//! `dependentExcluded`, injected conditional `allOf` fragments). A caller-supplied
//! overlay is compiled straight from the JSON it provides, so anything the
//! pipeline would have contributed is absent unless the caller states it
//! explicitly. Callers must not assume an overlay for a bundled type reproduces
//! that type's enriched schema.
//!
//! This module is intentionally dependency-free (only `serde`/`serde_json` +
//! `std`) and is **not** behind the `maintenance` feature, so the runtime can use the
//! transform without pulling in the build pipeline's heavy dependencies.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Named constants for every raw JSON-schema and CloudFormation provider-schema
/// keyword the compiler reads, grouped by how the compiled model represents
/// them. This module is the single source of truth for the vocabulary shared
/// between the build-time compilation pipeline and the runtime overlay
/// preflight in `schema-validator`.
pub mod keywords {
    // ─── Reference prefix ───────────────────────────────────────────────────

    /// The JSON pointer prefix under which definition references live.
    pub const DEFINITIONS_REF_PREFIX: &str = "#/definitions/";

    /// The JSON pointer prefix that metadata path arrays (`readOnlyProperties`,
    /// etc.) use to indicate a property path.
    pub const PROPERTIES_PATH_PREFIX: &str = "/properties/";

    // ─── Reference keyword ──────────────────────────────────────────────────

    /// The `$ref` keyword, pointing at a definition.
    pub const REF: &str = "$ref";

    // ─── Schema map keywords ────────────────────────────────────────────────
    //
    // These name JSON objects whose values are themselves schema objects,
    // compiled recursively into keyed maps.

    pub const PROPERTIES: &str = "properties";
    pub const DEFINITIONS: &str = "definitions";
    pub const PATTERN_PROPERTIES: &str = "patternProperties";

    /// The set of keywords naming schema-level maps compiled into keyed
    /// `BTreeMap<String, PropSchema>` fields.
    pub const SCHEMA_MAPS: &[&str] = &[PROPERTIES, DEFINITIONS, PATTERN_PROPERTIES];

    // ─── Composition keywords ───────────────────────────────────────────────
    //
    // Arrays of subschemas, each compiled into `Vec<SubSchema>` or split
    // into conditional entries.

    pub const ALL_OF: &str = "allOf";
    pub const ANY_OF: &str = "anyOf";
    pub const ONE_OF: &str = "oneOf";

    /// The full set of composition array keywords the compiler handles.
    pub const COMPOSITION: &[&str] = &[ALL_OF, ANY_OF, ONE_OF];

    // ─── Conditional keywords ───────────────────────────────────────────────
    //
    // The `if`/`then`/`else` conditional structure, only recognized inside
    // `allOf` entries by the compiler.

    pub const IF: &str = "if";
    pub const THEN: &str = "then";
    pub const ELSE: &str = "else";

    /// The set of conditional branch keywords the compiler recognizes inside
    /// `allOf` entries.
    pub const CONDITIONALS: &[&str] = &[IF, THEN, ELSE];

    // ─── Metadata pointer arrays ────────────────────────────────────────────
    //
    // Top-level arrays whose entries are `/properties/...` JSON pointers
    // converted to dot-notation property paths.

    pub const READ_ONLY_PROPERTIES: &str = "readOnlyProperties";
    pub const WRITE_ONLY_PROPERTIES: &str = "writeOnlyProperties";
    pub const CREATE_ONLY_PROPERTIES: &str = "createOnlyProperties";
    pub const DEPRECATED_PROPERTIES: &str = "deprecatedProperties";
    pub const CONDITIONAL_CREATE_ONLY_PROPERTIES: &str = "conditionalCreateOnlyProperties";
    pub const PRIMARY_IDENTIFIER: &str = "primaryIdentifier";

    /// Metadata pointer arrays that carry `/properties/...` paths.
    pub const METADATA_POINTER_ARRAYS: &[&str] = &[
        READ_ONLY_PROPERTIES,
        WRITE_ONLY_PROPERTIES,
        CREATE_ONLY_PROPERTIES,
        DEPRECATED_PROPERTIES,
        CONDITIONAL_CREATE_ONLY_PROPERTIES,
        PRIMARY_IDENTIFIER,
    ];

    // ─── String-array constraint keywords ───────────────────────────────────
    //
    // Keywords whose value is an array of property-name strings.

    pub const REQUIRED: &str = "required";
    pub const REQUIRED_OR: &str = "requiredOr";
    pub const REQUIRED_XOR: &str = "requiredXor";
    pub const UNIQUE_KEYS: &str = "uniqueKeys";

    /// Keywords whose value is a JSON array of property-name strings, validated
    /// as `Vec<String>`.
    pub const STRING_ARRAY_CONSTRAINTS: &[&str] = &[REQUIRED, REQUIRED_OR, REQUIRED_XOR, UNIQUE_KEYS];

    // ─── Dependency map keywords ────────────────────────────────────────────
    //
    // Keywords whose value is `{ "trigger": ["dep1", "dep2"] }`.

    pub const DEPENDENT_REQUIRED: &str = "dependentRequired";
    pub const DEPENDENT_EXCLUDED: &str = "dependentExcluded";

    /// Keywords compiled into `BTreeMap<String, Vec<String>>` dependency maps.
    pub const DEPENDENCY_MAPS: &[&str] = &[DEPENDENT_REQUIRED, DEPENDENT_EXCLUDED];

    // ─── Enum keywords ──────────────────────────────────────────────────────

    pub const ENUM: &str = "enum";
    pub const ENUM_CASE_INSENSITIVE: &str = "enumCaseInsensitive";
    pub const NOT: &str = "not";

    /// The two enum array keywords (exact and case-insensitive).
    pub const ENUM_KEYWORDS: &[&str] = &[ENUM, ENUM_CASE_INSENSITIVE];

    // ─── Numeric constraint keywords (f64) ──────────────────────────────────

    pub const MINIMUM: &str = "minimum";
    pub const MAXIMUM: &str = "maximum";
    pub const EXCLUSIVE_MINIMUM: &str = "exclusiveMinimum";
    pub const EXCLUSIVE_MAXIMUM: &str = "exclusiveMaximum";

    /// Keywords compiled into `Option<f64>` numeric bounds.
    pub const NUMERIC_CONSTRAINTS: &[&str] = &[MINIMUM, MAXIMUM, EXCLUSIVE_MINIMUM, EXCLUSIVE_MAXIMUM];

    // ─── Unsigned integer constraint keywords (u64) ─────────────────────────

    pub const MIN_LENGTH: &str = "minLength";
    pub const MAX_LENGTH: &str = "maxLength";
    pub const MIN_ITEMS: &str = "minItems";
    pub const MAX_ITEMS: &str = "maxItems";
    pub const MIN_PROPERTIES: &str = "minProperties";
    pub const MAX_PROPERTIES: &str = "maxProperties";

    /// Keywords compiled into `Option<u64>` length/count bounds.
    pub const U64_CONSTRAINTS: &[&str] =
        &[MIN_LENGTH, MAX_LENGTH, MIN_ITEMS, MAX_ITEMS, MIN_PROPERTIES, MAX_PROPERTIES];

    // ─── Boolean constraint keywords ────────────────────────────────────────

    pub const ADDITIONAL_PROPERTIES: &str = "additionalProperties";
    pub const UNIQUE_ITEMS: &str = "uniqueItems";

    /// Keywords compiled into `Option<bool>` flags.
    pub const BOOL_CONSTRAINTS: &[&str] = &[ADDITIONAL_PROPERTIES, UNIQUE_ITEMS];

    // ─── String constraint/metadata keywords ────────────────────────────────

    pub const PATTERN: &str = "pattern";
    pub const FORMAT: &str = "format";
    pub const REPLACEMENT_STRATEGY: &str = "replacementStrategy";
    pub const DOCUMENTATION_URL: &str = "documentationUrl";
    pub const SOURCE_URL: &str = "sourceUrl";

    /// Keywords compiled into `Option<String>` string values. `description` is
    /// deliberately absent: it is an annotation with no validation meaning and no
    /// reader in the validator or the engines, so it is not compiled at all (see
    /// [`REF_ANNOTATION_KEYWORDS`]).
    pub const STRING_CONSTRAINTS: &[&str] = &[PATTERN, FORMAT, REPLACEMENT_STRATEGY, DOCUMENTATION_URL, SOURCE_URL];

    // ─── Other compiled keywords ────────────────────────────────────────────

    pub const TYPE: &str = "type";
    pub(super) const SUPPORTED_PROPERTY_TYPES: &[&str] =
        &["array", "boolean", "double", "float", "integer", "null", "number", "object", "string"];
    pub const CONST: &str = "const";
    pub const ITEMS: &str = "items";
    pub const TYPE_NAME: &str = "typeName";

    // ─── Schema-valued and unrepresented validation keywords ────────────────

    pub const PROPERTY_NAMES: &str = "propertyNames";
    pub const CONTAINS: &str = "contains";
    pub const MIN_CONTAINS: &str = "minContains";
    pub const MAX_CONTAINS: &str = "maxContains";

    pub const UNREPRESENTED_VALIDATION_KEYWORDS: &[&str] =
        &[MIN_CONTAINS, MAX_CONTAINS, "additionalItems", "unevaluatedProperties"];

    // ─── multipleOf keyword ─────────────────────────────────────────────────

    pub const MULTIPLE_OF: &str = "multipleOf";

    // ─── dependencies keyword ───────────────────────────────────────────────
    //
    // Draft-07 `dependencies` can be array-form (unioned into
    // `dependentRequired`) or schema-form (compiled into `schema_dependencies`).

    pub const DEPENDENCIES: &str = "dependencies";

    /// Build-pipeline metadata attached to a rule-source schema fragment. It is
    /// compiled separately from JSON Schema constraints and rejected by the
    /// caller-overlay preflight.
    pub const DIAGNOSTIC_RULE: &str = "x-cloudformation-validate-diagnostic-rule";

    // ─── Relationship ref keyword ───────────────────────────────────────────

    pub const RELATIONSHIP_REF: &str = "relationshipRef";

    // ─── Annotation keywords ────────────────────────────────────────────────
    //
    // Keywords that carry no validation meaning and may appear beside a `$ref`
    // without causing an error.

    pub const REF_ANNOTATION_KEYWORDS: &[&str] = &[
        "description",
        "markdownDescription",
        "title",
        "examples",
        "default",
        "$comment",
        "insertionOrder",
        RELATIONSHIP_REF,
    ];

    // ─── compile_sub fields ─────────────────────────────────────────────────
    //
    // `compile_sub` now compiles a composition branch into a full `PropSchema`,
    // so it reads every constraint keyword that `compile_prop` reads. The
    // overlay's `COMPOSITION_ALLOWED_FIELDS` is validated against what the
    // runtime actually *evaluates* for composition entries - a separate,
    // narrower set managed in `schema-validator`.

    /// Fields read by `compile_sub`: since `SubSchema` is now `PropSchema`, this
    /// is the full set of property-schema keywords.
    pub const COMPILE_SUB_READS_ALL_PROP_FIELDS: bool = true;

    // ─── compile_condition_schema fields ────────────────────────────────────
    //
    // The exact set of keywords `compile_condition_schema` reads from an `if`
    // schema object.

    /// Fields read by `compile_condition_schema`: what a conditional `if` block
    /// may contain.
    pub const COMPILE_CONDITION_SCHEMA_FIELDS: &[&str] = &[PROPERTIES, REQUIRED, TYPE, ALL_OF, ANY_OF, ONE_OF, NOT];

    /// Direct value constraints evaluated against the instance selected by `if`.
    pub const CONDITION_VALUE_SCHEMA_FIELDS: &[&str] = &[
        REF,
        ENUM,
        ENUM_CASE_INSENSITIVE,
        CONST,
        PATTERN,
        FORMAT,
        MINIMUM,
        MAXIMUM,
        EXCLUSIVE_MINIMUM,
        EXCLUSIVE_MAXIMUM,
        MULTIPLE_OF,
        MIN_LENGTH,
        MAX_LENGTH,
        MIN_ITEMS,
        MAX_ITEMS,
        MIN_PROPERTIES,
        MAX_PROPERTIES,
        ADDITIONAL_PROPERTIES,
        UNIQUE_ITEMS,
        UNIQUE_KEYS,
        PATTERN_PROPERTIES,
        PROPERTY_NAMES,
        ITEMS,
        CONTAINS,
        DEPENDENT_REQUIRED,
        DEPENDENT_EXCLUDED,
        DEPENDENCIES,
        REQUIRED_OR,
        REQUIRED_XOR,
    ];
}

#[derive(Serialize, Deserialize)]
pub struct CompiledSchema {
    pub type_name: String,
    #[serde(default)]
    pub properties: BTreeMap<String, PropSchema>,
    #[serde(default)]
    pub definitions: BTreeMap<String, PropSchema>,
    #[serde(default)]
    pub required: Vec<String>,
    #[serde(default)]
    pub additional_properties: Option<bool>,
    #[serde(default)]
    pub read_only_properties: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub write_only_properties: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub create_only_properties: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deprecated_properties: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conditional_create_only_properties: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub primary_identifier: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replacement_strategy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub documentation_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_url: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub all_of: Vec<SubSchema>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub any_of: Vec<SubSchema>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub one_of: Vec<SubSchema>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub if_then_else: Vec<IfThenElse>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub dependent_required: BTreeMap<String, Vec<String>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub dependent_excluded: BTreeMap<String, Vec<String>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub schema_dependencies: BTreeMap<String, PropSchema>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_or: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_xor: Vec<String>,
}

#[derive(Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct DiagnosticRule {
    pub rule_id: String,
    #[serde(default)]
    pub all_matches: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConditionalSource {
    Direct,
    AllOf,
}

#[derive(Serialize, Deserialize, Default)]
pub struct IfThenElse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<ConditionalSource>,
    pub condition: ConditionSchema,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub then_schema: Option<SubSchema>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub else_schema: Option<SubSchema>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostic_rule: Option<DiagnosticRule>,
}

#[derive(Serialize, Deserialize, Default)]
pub struct ConditionSchema {
    /// A boolean JSON Schema condition. `true` always selects `then`; `false`
    /// always selects `else`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub constant: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_schema: Option<Box<PropSchema>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub properties: BTreeMap<String, PropSchema>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required: Vec<String>,
    /// Properties the condition requires to be absent (`properties.X: false`
    /// in JSON Schema rejects every value, so the instance can only satisfy the
    /// condition by omitting the property).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub absent: Vec<String>,
    /// The instance type the condition requires (`if: {"type": ...}`). A
    /// condition stating a type only matches an instance of that type; resource
    /// roots are always objects, so `"object"` is a no-op there while any other
    /// type makes the condition unsatisfiable at the root.
    #[serde(default, rename = "type", skip_serializing_if = "Option::is_none")]
    pub prop_type: Option<PropType>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub all_of: Vec<ConditionSchema>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub any_of: Vec<ConditionSchema>,
    /// When non-empty, exactly one of these sub-conditions must match.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub one_of: Vec<ConditionSchema>,
    /// When set, the condition matches only if this sub-condition does not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not: Option<Box<ConditionSchema>>,
}

#[derive(Serialize, Deserialize, Default)]
pub struct PropSchema {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostic_rule: Option<Box<DiagnosticRule>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boolean_schema: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ref_name: Option<String>,
    #[serde(default, rename = "type", skip_serializing_if = "Option::is_none")]
    pub prop_type: Option<PropType>,
    #[serde(default, rename = "enum", skip_serializing_if = "Vec::is_empty")]
    pub enum_values: Vec<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub enum_case_insensitive: Vec<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_enum: Vec<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_schema: Option<Box<PropSchema>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contains: Option<Box<PropSchema>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub property_names: Option<Box<PropSchema>>,
    #[serde(default, rename = "const", skip_serializing_if = "Option::is_none")]
    pub const_value: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pattern: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minimum: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maximum: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exclusive_minimum: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exclusive_maximum: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multiple_of: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_length: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_length: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_items: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_items: Option<u64>,
    /// `None` when the source schema omits `uniqueItems`, so an overlay that
    /// explicitly sets it to `false` can relax a bundled `true`. Serialization
    /// only emits the field when it is `true`, keeping the encoding identical to
    /// the plain-boolean form this replaced.
    #[serde(default, skip_serializing_if = "skip_unless_true")]
    pub unique_items: Option<bool>,
    /// Object fields whose combined values must be unique within this array.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unique_keys: Option<Box<[String]>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_properties: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_properties: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub properties: BTreeMap<String, PropSchema>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub additional_properties: Option<bool>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub pattern_properties: BTreeMap<String, PropSchema>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub items: Option<Box<PropSchema>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub all_of: Vec<SubSchema>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub any_of: Vec<SubSchema>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub one_of: Vec<SubSchema>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub if_then_else: Vec<IfThenElse>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub dependent_required: BTreeMap<String, Vec<String>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub dependent_excluded: BTreeMap<String, Vec<String>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub schema_dependencies: BTreeMap<String, PropSchema>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_or: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_xor: Vec<String>,
}
fn skip_unless_true(value: &Option<bool>) -> bool {
    *value != Some(true)
}

/// A composition branch is now a full property schema - every constraint that
/// `compile_prop` produces is available in a branch and evaluated by the runtime.
/// This alias maintains naming clarity at usage sites.
pub type SubSchema = PropSchema;

#[derive(Serialize, Deserialize)]
#[serde(untagged)]
pub enum PropType {
    Single(String),
    Multi(Vec<String>),
}

/// Convert `/properties/X/Y/Z` paths to `X.Y.Z` dot notation.
fn convert_property_paths(raw: &serde_json::Value) -> Vec<String> {
    raw.as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| {
                    v.as_str()
                        .and_then(|s| s.strip_prefix(keywords::PROPERTIES_PATH_PREFIX))
                        .map(|s| s.replace('/', "."))
                })
                .collect()
        })
        .unwrap_or_default()
}

/// How to treat constraint keywords written beside a `$ref`.
///
/// Draft-07 - the dialect provider schemas are written against, and the one the
/// CloudFormation registry itself validates with - ignores every keyword beside
/// a `$ref`. The build pipeline compiles bundled schemas with [`Self::Ignore`]
/// so the engine never enforces more than CloudFormation's own contract. Overlay
/// schemas are compiled with [`Self::Enforce`]: the author supplied the sibling
/// constraints deliberately, and they are merged onto the referenced definition
/// at validation time (`PropSchema::resolve`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefSiblings {
    /// Compile constraint siblings beside a `$ref` and enforce them.
    Enforce,
    /// Drop everything beside a `$ref`, matching draft-07 evaluation.
    Ignore,
}

/// Compiles a raw provider schema with [`RefSiblings::Enforce`] - the overlay
/// path. The build pipeline uses [`compile_schema_with`] and
/// [`RefSiblings::Ignore`] instead; see [`RefSiblings`].
pub fn compile_schema(type_name: &str, raw: &serde_json::Value) -> CompiledSchema {
    compile_schema_with(type_name, raw, RefSiblings::Enforce)
}

/// Compiles a raw CloudFormation resource provider schema into the compiled
/// representation.
///
/// This transform is richer than the one that produced older committed
/// `compiled_schemas.json` artifacts (full composition branches, property-level
/// conditionals, `multipleOf`, draft-07 array-form `dependencies`), so
/// **regenerating the committed artifact changes what bundled schemas enforce**.
/// A regeneration must be validated against the full template corpus on both
/// engines before it is committed.
pub fn compile_schema_with(type_name: &str, raw: &serde_json::Value, ref_siblings: RefSiblings) -> CompiledSchema {
    let mut defs = BTreeMap::new();
    if let Some(d) = raw.get(keywords::DEFINITIONS).and_then(|v| v.as_object()) {
        for (k, v) in d {
            defs.insert(k.clone(), compile_prop_with(v, ref_siblings));
        }
    }
    // RegisterTaskDefinition accepts duplicate environment names (including on Fargate).
    // The enhanced schema currently declares them unique; retain any other or future key tuple.
    if type_name == "AWS::ECS::TaskDefinition"
        && ref_siblings == RefSiblings::Ignore
        && let Some(environment) =
            defs.get_mut("ContainerDefinition").and_then(|container| container.properties.get_mut("Environment"))
        && environment.unique_keys.as_deref().is_some_and(|keys| keys == ["Name"])
    {
        environment.unique_keys = None;
    }
    let mut props = BTreeMap::new();
    if let Some(p) = raw.get(keywords::PROPERTIES).and_then(|v| v.as_object()) {
        for (k, v) in p {
            props.insert(k.clone(), compile_prop_with(v, ref_siblings));
        }
    }

    let mut all_of = Vec::new();
    let mut if_then_else = Vec::new();
    if raw.get(keywords::IF).is_some()
        && let Some(conditional) = compile_if_then_else(raw, ref_siblings, ConditionalSource::Direct)
    {
        if_then_else.push(conditional);
    }
    if let Some(arr) = raw.get(keywords::ALL_OF).and_then(|v| v.as_array()) {
        for item in arr {
            if is_conditional_conjunct(item, ref_siblings) {
                if let Some(ite) = compile_if_then_else(item, ref_siblings, ConditionalSource::AllOf) {
                    if_then_else.push(ite);
                }
                if let Some(siblings) = compile_conditional_siblings(item, ref_siblings) {
                    all_of.push(siblings);
                }
            } else if let Some(exclusion) = compile_negated_property_exclusion(item, ref_siblings) {
                if_then_else.push(exclusion);
            } else {
                all_of.push(compile_sub(item, ref_siblings));
            }
        }
    }

    CompiledSchema {
        type_name: type_name.to_string(),
        properties: props,
        definitions: defs,
        required: str_arr(raw.get(keywords::REQUIRED)),
        additional_properties: raw.get(keywords::ADDITIONAL_PROPERTIES).and_then(|v| v.as_bool()),
        read_only_properties: convert_property_paths(
            raw.get(keywords::READ_ONLY_PROPERTIES).unwrap_or(&serde_json::Value::Null),
        ),
        write_only_properties: convert_property_paths(
            raw.get(keywords::WRITE_ONLY_PROPERTIES).unwrap_or(&serde_json::Value::Null),
        ),
        create_only_properties: convert_property_paths(
            raw.get(keywords::CREATE_ONLY_PROPERTIES).unwrap_or(&serde_json::Value::Null),
        ),
        deprecated_properties: convert_property_paths(
            raw.get(keywords::DEPRECATED_PROPERTIES).unwrap_or(&serde_json::Value::Null),
        ),
        conditional_create_only_properties: convert_property_paths(
            raw.get(keywords::CONDITIONAL_CREATE_ONLY_PROPERTIES).unwrap_or(&serde_json::Value::Null),
        ),
        primary_identifier: convert_property_paths(
            raw.get(keywords::PRIMARY_IDENTIFIER).unwrap_or(&serde_json::Value::Null),
        ),
        replacement_strategy: raw
            .get(keywords::REPLACEMENT_STRATEGY)
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(String::from),
        documentation_url: raw
            .get(keywords::DOCUMENTATION_URL)
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(String::from),
        source_url: raw.get(keywords::SOURCE_URL).and_then(|v| v.as_str()).filter(|s| !s.is_empty()).map(String::from),
        all_of,
        any_of: compile_subs(raw.get(keywords::ANY_OF), ref_siblings),
        one_of: compile_subs(raw.get(keywords::ONE_OF), ref_siblings),
        if_then_else,
        dependent_required: compile_dependent_required(raw),
        dependent_excluded: str_map(raw.get(keywords::DEPENDENT_EXCLUDED)),
        schema_dependencies: compile_schema_dependencies(raw, ref_siblings),
        required_or: str_arr(raw.get(keywords::REQUIRED_OR)),
        required_xor: str_arr(raw.get(keywords::REQUIRED_XOR)),
    }
}

/// Compile `dependentRequired` and draft-07 `dependencies` (array-form) into a
/// unified dependent_required map.
fn compile_dependent_required(raw: &serde_json::Value) -> BTreeMap<String, Vec<String>> {
    let mut dep_req = str_map(raw.get(keywords::DEPENDENT_REQUIRED));
    if let Some(deps_obj) = raw.get(keywords::DEPENDENCIES).and_then(|v| v.as_object()) {
        for (trigger, value) in deps_obj {
            if let Some(arr) = value.as_array() {
                let names: Vec<String> = arr.iter().filter_map(|v| v.as_str().map(String::from)).collect();
                if !names.is_empty() {
                    dep_req.entry(trigger.clone()).or_default().extend(names);
                }
            }
        }
    }
    for deps in dep_req.values_mut() {
        deps.sort();
        deps.dedup();
    }
    dep_req
}

fn compile_schema_dependencies(raw: &serde_json::Value, ref_siblings: RefSiblings) -> BTreeMap<String, PropSchema> {
    raw.get(keywords::DEPENDENCIES)
        .and_then(|value| value.as_object())
        .map(|dependencies| {
            dependencies
                .iter()
                .filter(|(_, dependency)| dependency.is_object() || dependency.is_boolean())
                .map(|(trigger, dependency)| (trigger.clone(), compile_prop_with(dependency, ref_siblings)))
                .collect()
        })
        .unwrap_or_default()
}

fn compile_negated_property_exclusion(raw: &serde_json::Value, ref_siblings: RefSiblings) -> Option<IfThenElse> {
    let branch = raw.as_object()?;
    if branch.keys().any(|key| key != keywords::NOT && !keywords::REF_ANNOTATION_KEYWORDS.contains(&key.as_str())) {
        return None;
    }

    let negated_schema = branch.get(keywords::NOT)?;
    let negated_members = negated_schema.as_object()?;
    if negated_members.keys().any(|key| {
        !matches!(key.as_str(), keywords::PROPERTIES | keywords::REQUIRED | keywords::TYPE)
            && !keywords::REF_ANNOTATION_KEYWORDS.contains(&key.as_str())
    }) {
        return None;
    }

    let excluded_properties = str_arr(negated_members.get(keywords::REQUIRED));
    if excluded_properties.len() != 2 {
        return None;
    }
    if let Some(property_constraints) = negated_members.get(keywords::PROPERTIES).and_then(|value| value.as_object())
        && property_constraints.keys().any(|property| !excluded_properties.contains(property))
    {
        return None;
    }

    let mut dependent_excluded = BTreeMap::new();
    dependent_excluded.insert(excluded_properties[0].clone(), vec![excluded_properties[1].clone()]);
    dependent_excluded.insert(excluded_properties[1].clone(), vec![excluded_properties[0].clone()]);

    Some(IfThenElse {
        source: Some(ConditionalSource::AllOf),
        condition: compile_condition_schema(negated_schema, ref_siblings),
        then_schema: Some(SubSchema { dependent_excluded, ..Default::default() }),
        else_schema: None,
        diagnostic_rule: None,
    })
}

fn compile_diagnostic_rule(raw: &serde_json::Value) -> Option<DiagnosticRule> {
    raw.get(keywords::DIAGNOSTIC_RULE)
        .cloned()
        .and_then(|value| serde_json::from_value(value).ok())
        .filter(|rule: &DiagnosticRule| !rule.rule_id.is_empty())
}

fn propagate_diagnostic_rule(schema: &mut PropSchema, inherited_rule: &DiagnosticRule) {
    let rule = schema.diagnostic_rule.as_deref().unwrap_or(inherited_rule).clone();
    for nested in schema.not_schema.iter_mut().chain(&mut schema.contains).chain(&mut schema.property_names) {
        propagate_diagnostic_rule(nested, &rule);
    }
    for nested in schema
        .properties
        .values_mut()
        .chain(schema.pattern_properties.values_mut())
        .chain(schema.schema_dependencies.values_mut())
    {
        propagate_diagnostic_rule(nested, &rule);
    }
    if let Some(items) = schema.items.as_mut() {
        propagate_diagnostic_rule(items, &rule);
    }
    for branch in schema.all_of.iter_mut().chain(schema.any_of.iter_mut()).chain(schema.one_of.iter_mut()) {
        propagate_diagnostic_rule(branch, &rule);
    }
    for conditional in &mut schema.if_then_else {
        if conditional.diagnostic_rule.is_none() {
            conditional.diagnostic_rule = Some(rule.clone());
        }
        let conditional_rule = conditional.diagnostic_rule.as_ref().unwrap_or(&rule).clone();
        for branch in conditional.then_schema.iter_mut().chain(conditional.else_schema.iter_mut()) {
            propagate_diagnostic_rule(branch, &conditional_rule);
        }
    }
}

fn compile_if_then_else(
    raw: &serde_json::Value,
    ref_siblings: RefSiblings,
    source: ConditionalSource,
) -> Option<IfThenElse> {
    let if_val = raw.get(keywords::IF)?;
    let condition = compile_condition_schema(if_val, ref_siblings);
    let then_schema = raw.get(keywords::THEN).map(|branch| compile_sub(branch, ref_siblings));
    let else_schema = raw.get(keywords::ELSE).map(|branch| compile_sub(branch, ref_siblings));
    if then_schema.is_none() && else_schema.is_none() {
        return None;
    }
    let diagnostic_rule = compile_diagnostic_rule(raw);
    let mut conditional = IfThenElse { source: Some(source), condition, then_schema, else_schema, diagnostic_rule };
    if let Some(rule) = conditional.diagnostic_rule.clone() {
        for branch in conditional.then_schema.iter_mut().chain(conditional.else_schema.iter_mut()) {
            propagate_diagnostic_rule(branch, &rule);
        }
    }
    Some(conditional)
}

fn is_conditional_conjunct(raw: &serde_json::Value, ref_siblings: RefSiblings) -> bool {
    raw.get(keywords::IF).is_some() && (ref_siblings == RefSiblings::Enforce || raw.get(keywords::REF).is_none())
}

fn compile_conditional_siblings(raw: &serde_json::Value, ref_siblings: RefSiblings) -> Option<SubSchema> {
    let members = raw.as_object()?;
    let sibling_members: serde_json::Map<String, serde_json::Value> = members
        .iter()
        .filter(|(keyword, _)| {
            !matches!(keyword.as_str(), keywords::IF | keywords::THEN | keywords::ELSE | keywords::DIAGNOSTIC_RULE)
                && !keywords::REF_ANNOTATION_KEYWORDS.contains(&keyword.as_str())
        })
        .map(|(keyword, value)| (keyword.clone(), value.clone()))
        .collect();
    (!sibling_members.is_empty()).then(|| compile_sub(&serde_json::Value::Object(sibling_members), ref_siblings))
}

/// Compile the JSON Schema predicate used by a conditional extension.
///
/// Callers choose how `$ref` siblings are handled because bundled schemas use
/// draft-07 semantics while caller-provided overlays enforce their siblings.
pub fn compile_condition_schema(raw: &serde_json::Value, ref_siblings: RefSiblings) -> ConditionSchema {
    let obj = match raw {
        serde_json::Value::Bool(constant) => {
            return ConditionSchema { constant: Some(*constant), ..Default::default() };
        }
        serde_json::Value::Object(object) => object,
        _ => return ConditionSchema::default(),
    };
    if obj.contains_key(keywords::REF) && ref_siblings == RefSiblings::Ignore {
        return ConditionSchema {
            value_schema: Some(Box::new(compile_prop_with(raw, ref_siblings))),
            ..Default::default()
        };
    }
    let mut props = BTreeMap::new();
    let mut absent = Vec::new();
    if let Some(p) = obj.get(keywords::PROPERTIES).and_then(|v| v.as_object()) {
        for (k, v) in p {
            if v == &serde_json::Value::Bool(false) {
                absent.push(k.clone());
            } else {
                props.insert(k.clone(), compile_prop_with(v, ref_siblings));
            }
        }
    }
    let compile_sub_conditions = |keyword: &str| -> Vec<ConditionSchema> {
        obj.get(keyword)
            .and_then(|v| v.as_array())
            .map(|arr| arr.iter().map(|entry| compile_condition_schema(entry, ref_siblings)).collect())
            .unwrap_or_default()
    };
    let prop_type = obj.get(keywords::TYPE).map(compile_prop_type);
    let value_members: serde_json::Map<String, serde_json::Value> = obj
        .iter()
        .filter(|(keyword, _)| keywords::CONDITION_VALUE_SCHEMA_FIELDS.contains(&keyword.as_str()))
        .map(|(keyword, value)| (keyword.clone(), value.clone()))
        .collect();
    let value_schema = (!value_members.is_empty()).then(|| {
        let mut schema = compile_prop_with(&serde_json::Value::Object(value_members), ref_siblings);
        if schema.additional_properties == Some(false) {
            // The condition checks property values separately. Its closed-object check
            // still needs the declared names to distinguish them from additional keys.
            schema.properties = props.keys().chain(&absent).map(|name| (name.clone(), PropSchema::default())).collect();
        }
        Box::new(schema)
    });
    let states_condition = obj.iter().any(|(keyword, value)| match keyword.as_str() {
        keywords::PROPERTIES => value.as_object().is_none_or(|properties| !properties.is_empty()),
        keywords::REQUIRED => value.as_array().is_none_or(|required| !required.is_empty()),
        keyword => {
            keywords::COMPILE_CONDITION_SCHEMA_FIELDS.contains(&keyword)
                || keywords::CONDITION_VALUE_SCHEMA_FIELDS.contains(&keyword)
        }
    });
    ConditionSchema {
        constant: (!states_condition).then_some(true),
        value_schema,
        properties: props,
        required: str_arr(obj.get(keywords::REQUIRED)),
        absent,
        prop_type,
        all_of: compile_sub_conditions(keywords::ALL_OF),
        any_of: compile_sub_conditions(keywords::ANY_OF),
        one_of: compile_sub_conditions(keywords::ONE_OF),
        not: obj.get(keywords::NOT).map(|negated| Box::new(compile_condition_schema(negated, ref_siblings))),
    }
}

/// Reports unsupported resource assertions, conditionals and references at compiled schema locations.
pub fn unsupported_root_conditionals(type_name: &str, raw: &serde_json::Value) -> Vec<String> {
    audit_resource_schema(type_name, raw).messages
}

#[derive(Default)]
pub(crate) struct ConditionalAudit {
    pub(crate) messages: Vec<String>,
    pub(crate) invalid: bool,
}

impl ConditionalAudit {
    fn reject(&mut self, reason: String) {
        self.invalid = true;
        self.messages.push(reason);
    }
}

/// Whether a resource-level type accepts CloudFormation's object-valued properties.
pub fn is_supported_resource_root_type(value: &serde_json::Value) -> bool {
    value.as_str() == Some("RESOURCE")
        || (is_supported_property_type(value)
            && (value.as_str() == Some("object")
                || value.as_array().is_some_and(|types| types.iter().any(|t| t.as_str() == Some("object")))))
}

/// Whether an assertion relevant to a resource object has no field in `CompiledSchema`.
pub fn is_unrepresented_resource_root_keyword(keyword: &str) -> bool {
    matches!(
        keyword,
        keywords::REF
            | keywords::NOT
            | keywords::CONST
            | keywords::ENUM
            | keywords::ENUM_CASE_INSENSITIVE
            | keywords::MIN_PROPERTIES
            | keywords::MAX_PROPERTIES
            | keywords::PROPERTY_NAMES
            | keywords::PATTERN_PROPERTIES
    ) || keywords::UNREPRESENTED_VALIDATION_KEYWORDS.contains(&keyword)
}

pub(crate) fn audit_resource_schema(type_name: &str, raw: &serde_json::Value) -> ConditionalAudit {
    let mut findings = audit_conditionals(type_name, raw, raw);
    let Some(members) = raw.as_object() else {
        findings.reject(format!("{type_name} must be a resource schema object"));
        return findings;
    };
    if members.contains_key(keywords::REF) {
        // Draft-07 ignores all assertion siblings. The reference walker checks the target.
        findings.messages.push(format!("{type_name}.$ref has no representation at the resource schema root"));
        return findings;
    }
    if let Some(value) = members.get(keywords::TYPE)
        && !is_supported_resource_root_type(value)
    {
        findings.reject(format!("{type_name}.type must allow an object"));
    }
    let custom_resource = type_name == "AWS::CloudFormation::CustomResource";
    // Preserve the runtime's dynamic custom properties only for the shipped catch-all.
    let custom_properties = custom_resource
        && raw.get(keywords::ADDITIONAL_PROPERTIES).and_then(serde_json::Value::as_bool) == Some(false)
        && raw.get(keywords::PATTERN_PROPERTIES)
            == Some(&serde_json::json!({".*":{"type":["string","integer","number","array","object"]}}));
    if custom_resource && !custom_properties {
        findings
            .messages
            .push(format!("{type_name}.patternProperties changed the custom resource dynamic-property contract"));
    }
    for (key, value) in members {
        if key == keywords::ADDITIONAL_PROPERTIES || is_unrepresented_resource_root_keyword(key) {
            audit_schema_keyword_value(key, value, members, type_name, &mut findings);
            if key != keywords::ADDITIONAL_PROPERTIES && !(key == keywords::PATTERN_PROPERTIES && custom_resource) {
                findings.messages.push(format!("{type_name}.{key} has no representation at the resource schema root"));
            }
        }
    }
    findings
}

pub(crate) fn audit_conditionals(
    location: &str,
    raw: &serde_json::Value,
    resource_schema: &serde_json::Value,
) -> ConditionalAudit {
    let mut findings = ConditionalAudit::default();
    audit_schema_conditionals(raw, location, false, &mut findings);
    audit_conditional_references(
        raw,
        location,
        ConditionalReferenceContext::Normal,
        resource_schema,
        &mut BTreeSet::new(),
        &mut BTreeSet::new(),
        0,
        &mut findings,
    );
    findings.messages.sort();
    findings.messages.dedup();
    findings
}

const SUPPORTED_CONDITIONAL_BRANCH_KEYWORDS: &[&str] = &[
    keywords::REF,
    keywords::PROPERTIES,
    keywords::PATTERN_PROPERTIES,
    keywords::PROPERTY_NAMES,
    keywords::ITEMS,
    keywords::CONTAINS,
    keywords::ALL_OF,
    keywords::ANY_OF,
    keywords::ONE_OF,
    keywords::IF,
    keywords::THEN,
    keywords::ELSE,
    keywords::REQUIRED,
    keywords::REQUIRED_OR,
    keywords::REQUIRED_XOR,
    keywords::DEPENDENT_REQUIRED,
    keywords::DEPENDENT_EXCLUDED,
    keywords::DEPENDENCIES,
    keywords::ENUM,
    keywords::ENUM_CASE_INSENSITIVE,
    keywords::NOT,
    keywords::MINIMUM,
    keywords::MAXIMUM,
    keywords::EXCLUSIVE_MINIMUM,
    keywords::EXCLUSIVE_MAXIMUM,
    keywords::MULTIPLE_OF,
    keywords::MIN_LENGTH,
    keywords::MAX_LENGTH,
    keywords::MIN_ITEMS,
    keywords::MAX_ITEMS,
    keywords::MIN_PROPERTIES,
    keywords::MAX_PROPERTIES,
    keywords::ADDITIONAL_PROPERTIES,
    keywords::UNIQUE_ITEMS,
    keywords::UNIQUE_KEYS,
    keywords::PATTERN,
    keywords::FORMAT,
    keywords::TYPE,
    keywords::CONST,
];

/// Whether a raw JSON Schema type names one or more distinct types enforced by the validator.
pub fn is_supported_property_type(value: &serde_json::Value) -> bool {
    let known_type = |value: &serde_json::Value| {
        value.as_str().is_some_and(|name| keywords::SUPPORTED_PROPERTY_TYPES.contains(&name))
    };
    known_type(value)
        || value.as_array().is_some_and(|names| {
            !names.is_empty()
                && names.iter().enumerate().all(|(index, name)| known_type(name) && !names[..index].contains(name))
        })
}

fn audit_prop_schema_members(
    members: &serde_json::Map<String, serde_json::Value>,
    location: &str,
    findings: &mut ConditionalAudit,
) {
    for (keyword, value) in members {
        if keyword == keywords::DIAGNOSTIC_RULE || keywords::REF_ANNOTATION_KEYWORDS.contains(&keyword.as_str()) {
            continue;
        }
        if !SUPPORTED_CONDITIONAL_BRANCH_KEYWORDS.contains(&keyword.as_str()) {
            findings.messages.push(format!(
                "{location} uses conditional branch keyword the compiler does not represent: '{keyword}'"
            ));
            continue;
        }
        audit_schema_keyword_value(keyword, value, members, location, findings);
    }
}

fn audit_schema_keyword_value(
    keyword: &str,
    value: &serde_json::Value,
    members: &serde_json::Map<String, serde_json::Value>,
    location: &str,
    findings: &mut ConditionalAudit,
) {
    match keyword {
        keywords::REF | keywords::PATTERN | keywords::FORMAT if !value.is_string() => {
            findings.reject(format!("{location}.{keyword} must be a string"));
        }
        keywords::TYPE if !is_supported_property_type(value) => {
            findings.reject(format!(
                "{location}.type must name a supported type or a non-empty array of unique supported types"
            ));
        }
        keywords::ENUM | keywords::ENUM_CASE_INSENSITIVE
            if value.as_array().is_none_or(|entries| {
                entries.is_empty() || entries.iter().enumerate().any(|(index, entry)| entries[..index].contains(entry))
            }) =>
        {
            findings.reject(format!("{location}.{keyword} must be a non-empty array of unique values"));
        }
        keywords::PATTERN_PROPERTIES | keywords::PROPERTIES if !value.is_object() => {
            findings.reject(format!("{location}.{keyword} must be an object"));
        }
        keywords::ITEMS
            if value.as_array().is_some_and(|items| {
                !items.is_empty() && items.iter().all(|item| item.is_object() || item.is_boolean())
            }) =>
        {
            findings.messages.push(format!("{location}.items uses unsupported tuple validation"));
        }
        keywords::ITEMS | keywords::CONTAINS | keywords::PROPERTY_NAMES
            if !value.is_object() && !value.is_boolean() =>
        {
            findings.reject(format!("{location}.{keyword} must be a schema object or boolean"));
        }
        keywords::ALL_OF | keywords::ANY_OF | keywords::ONE_OF
            if value.as_array().is_none_or(|entries| {
                entries.is_empty() || entries.iter().any(|entry| !entry.is_object() && !entry.is_boolean())
            }) =>
        {
            findings.reject(format!("{location}.{keyword} must contain only schema objects or booleans"));
        }
        keywords::REQUIRED | keywords::REQUIRED_OR | keywords::REQUIRED_XOR | keywords::UNIQUE_KEYS
            if value.as_array().is_none_or(|entries| {
                entries.iter().any(|entry| !entry.is_string())
                    || entries.iter().enumerate().any(|(index, entry)| entries[..index].contains(entry))
            }) =>
        {
            findings.reject(format!("{location}.{keyword} must be an array of unique strings"));
        }
        keywords::DEPENDENT_REQUIRED | keywords::DEPENDENT_EXCLUDED => match value.as_object() {
            Some(dependencies)
                if dependencies.values().all(|entry| {
                    entry.as_array().is_some_and(|items| items.iter().all(serde_json::Value::is_string))
                }) => {}
            _ => findings.reject(format!("{location}.{keyword} must map property names to arrays of strings")),
        },
        keywords::DEPENDENCIES => match value.as_object() {
            Some(dependencies)
                if dependencies.values().all(|entry| {
                    entry.as_array().is_some_and(|items| items.iter().all(serde_json::Value::is_string))
                        || entry.is_object()
                        || entry.is_boolean()
                }) => {}
            _ => findings.reject(format!("{location}.dependencies must contain property arrays or schema objects")),
        },
        keywords::ADDITIONAL_PROPERTIES if value.is_object() => {
            findings
                .messages
                .push(format!("{location}.additionalProperties uses a schema the compiler does not represent"));
        }
        keywords::ADDITIONAL_PROPERTIES | keywords::UNIQUE_ITEMS if !value.is_boolean() => {
            findings.reject(format!("{location}.{keyword} must be a boolean"));
        }
        keywords::MINIMUM | keywords::MAXIMUM | keywords::EXCLUSIVE_MINIMUM | keywords::EXCLUSIVE_MAXIMUM
            if !value.is_number() =>
        {
            findings.reject(format!("{location}.{keyword} must be a number"));
        }
        keywords::MULTIPLE_OF if value.as_f64().is_none_or(|multiple| multiple <= 0.0) => {
            findings.reject(format!("{location}.multipleOf must be a positive number"));
        }
        keywords::MIN_LENGTH
        | keywords::MAX_LENGTH
        | keywords::MIN_ITEMS
        | keywords::MAX_ITEMS
        | keywords::MIN_PROPERTIES
        | keywords::MAX_PROPERTIES
            if value.as_u64().is_none() =>
        {
            findings.reject(format!("{location}.{keyword} must be a non-negative integer"));
        }
        keywords::NOT if !value.is_object() && !value.is_boolean() => {
            findings.reject(format!("{location}.not must be a schema object or boolean"));
        }
        keywords::THEN | keywords::ELSE if !members.contains_key(keywords::IF) => {
            findings.reject(format!("{location}.{keyword} requires an adjacent if schema"));
        }
        _ => {}
    }
    if matches!(keyword, keywords::PROPERTIES | keywords::PATTERN_PROPERTIES)
        && let Some(properties) = value.as_object()
    {
        for (name, property_schema) in properties {
            if !property_schema.is_object() && !property_schema.is_boolean() {
                findings.reject(format!("{location}.{keyword}.{name} must be a schema object or boolean"));
            }
        }
    }
}

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
enum ConditionalReferenceContext {
    Normal,
    Branch,
}

const MAX_CONDITIONAL_REFERENCE_DEPTH: usize = 64;

fn audit_conditional_references(
    schema: &serde_json::Value,
    location: &str,
    context: ConditionalReferenceContext,
    resource_schema: &serde_json::Value,
    active_references: &mut BTreeSet<(ConditionalReferenceContext, String)>,
    completed_references: &mut BTreeSet<(ConditionalReferenceContext, String)>,
    depth: usize,
    findings: &mut ConditionalAudit,
) {
    if depth > MAX_CONDITIONAL_REFERENCE_DEPTH {
        findings
            .messages
            .push(format!("{location} exceeds conditional reference depth {MAX_CONDITIONAL_REFERENCE_DEPTH}"));
        return;
    }
    let Some(members) = schema.as_object() else {
        return;
    };

    if let Some(reference) = members.get(keywords::REF) {
        let Some(reference) = reference.as_str() else {
            findings.reject(format!("{location}.$ref must be a string"));
            return;
        };
        if reference.contains(char::is_whitespace)
            || reference.chars().any(char::is_control)
            || reference
                .split('%')
                .skip(1)
                .any(|suffix| suffix.as_bytes().get(..2).is_none_or(|digits| !digits.iter().all(u8::is_ascii_hexdigit)))
        {
            findings.reject(format!("{location} contains malformed reference '{reference}'"));
            return;
        }
        let Some(pointer) = reference.strip_prefix('#').filter(|pointer| pointer.starts_with('/')) else {
            findings.messages.push(format!("{location} uses unsupported reference '{reference}'"));
            return;
        };
        if pointer.as_bytes().windows(2).any(|pair| pair[0] == b'~' && !matches!(pair[1], b'0' | b'1'))
            || pointer.ends_with('~')
        {
            findings.reject(format!("{location} contains malformed JSON pointer '{reference}'"));
            return;
        }
        let name =
            reference.strip_prefix(keywords::DEFINITIONS_REF_PREFIX).filter(|name| !name.contains(['/', '~', '%']));
        // Most CloudFormation references are direct named definitions. The compiled model
        // cannot represent valid pointers into a nested schema or an external document.
        let target = match name {
            Some(name) => resource_schema.get(keywords::DEFINITIONS).and_then(|definitions| definitions.get(name)),
            None if pointer.contains('%') => {
                findings.messages.push(format!("{location} uses unsupported reference '{reference}'"));
                return;
            }
            None => resource_schema.pointer(pointer),
        };
        let Some(target) = target else {
            if let Some(name) = name {
                findings.reject(format!("{location} references missing definition '{name}'"));
            } else {
                findings.reject(format!("{location} references missing schema '{reference}'"));
            }
            return;
        };
        if !target.is_object() && !target.is_boolean() {
            findings.reject(format!("{location} reference '{reference}' must resolve to a schema object or boolean"));
            return;
        }
        let Some(name) = name else {
            findings.messages.push(format!("{location} uses unsupported reference '{reference}'"));
            return;
        };
        if context == ConditionalReferenceContext::Normal {
            // Definitions are already audited as schema locations. Following them here would
            // duplicate work. A reference inside a predicate or branch has a narrower vocabulary.
            return;
        }
        let reference_key = (context, name.to_string());
        if completed_references.contains(&reference_key) {
            return;
        }
        if !active_references.insert(reference_key.clone()) {
            return;
        }
        audit_schema_conditionals(target, &format!("{location}.$ref({name})"), true, findings);
        audit_conditional_references(
            target,
            &format!("{location}.$ref({name})"),
            context,
            resource_schema,
            active_references,
            completed_references,
            depth + 1,
            findings,
        );
        active_references.remove(&reference_key);
        completed_references.insert(reference_key);
        return;
    }

    if let Some(condition) = members.get(keywords::IF) {
        audit_conditional_references(
            condition,
            &format!("{location}.if"),
            ConditionalReferenceContext::Branch,
            resource_schema,
            active_references,
            completed_references,
            depth + 1,
            findings,
        );
        for keyword in [keywords::THEN, keywords::ELSE] {
            if let Some(branch) = members.get(keyword) {
                audit_conditional_references(
                    branch,
                    &format!("{location}.{keyword}"),
                    ConditionalReferenceContext::Branch,
                    resource_schema,
                    active_references,
                    completed_references,
                    depth + 1,
                    findings,
                );
            }
        }
    }

    for keyword in [keywords::PROPERTIES, keywords::PATTERN_PROPERTIES, keywords::DEFINITIONS] {
        if let Some(children) = members.get(keyword).and_then(serde_json::Value::as_object) {
            for (name, child) in children {
                audit_conditional_references(
                    child,
                    &format!("{location}.{keyword}.{name}"),
                    context,
                    resource_schema,
                    active_references,
                    completed_references,
                    depth + 1,
                    findings,
                );
            }
        }
    }
    for keyword in
        [keywords::ITEMS, keywords::CONTAINS, keywords::PROPERTY_NAMES, keywords::NOT, keywords::ADDITIONAL_PROPERTIES]
    {
        if let Some(nested_schema) = members.get(keyword)
            && !(keyword == keywords::ITEMS && nested_schema.is_array())
        {
            audit_conditional_references(
                nested_schema,
                &format!("{location}.{keyword}"),
                context,
                resource_schema,
                active_references,
                completed_references,
                depth + 1,
                findings,
            );
        }
    }
    if let Some(dependencies) = members.get(keywords::DEPENDENCIES).and_then(serde_json::Value::as_object) {
        for (trigger, dependency) in dependencies {
            if dependency.is_object() || dependency.is_boolean() {
                audit_conditional_references(
                    dependency,
                    &format!("{location}.dependencies.{trigger}"),
                    context,
                    resource_schema,
                    active_references,
                    completed_references,
                    depth + 1,
                    findings,
                );
            }
        }
    }
    for keyword in [keywords::ALL_OF, keywords::ANY_OF, keywords::ONE_OF, keywords::ITEMS] {
        if let Some(branches) = members.get(keyword).and_then(serde_json::Value::as_array) {
            for (index, branch) in branches.iter().enumerate() {
                audit_conditional_references(
                    branch,
                    &format!("{location}.{keyword}[{index}]"),
                    context,
                    resource_schema,
                    active_references,
                    completed_references,
                    depth + 1,
                    findings,
                );
            }
        }
    }
}

fn contains_conditional(schema: &serde_json::Value) -> bool {
    match schema {
        serde_json::Value::Object(members) => {
            members.contains_key(keywords::IF) || members.values().any(contains_conditional)
        }
        serde_json::Value::Array(entries) => entries.iter().any(contains_conditional),
        _ => false,
    }
}

fn audit_schema_conditionals(
    schema: &serde_json::Value,
    location: &str,
    is_conditional_branch: bool,
    findings: &mut ConditionalAudit,
) {
    let members = match schema {
        serde_json::Value::Object(members) => members,
        serde_json::Value::Bool(_) => return,
        _ if is_conditional_branch => {
            findings.reject(format!("{location} must be a schema object or boolean"));
            return;
        }
        _ => return,
    };
    // The reference walker checks the target. Bundled draft-07 inputs ignore its siblings.
    if members.contains_key(keywords::REF) {
        return;
    }
    if let Some(additional_schema) = members.get(keywords::ADDITIONAL_PROPERTIES)
        && additional_schema.is_object()
        && contains_conditional(additional_schema)
    {
        findings.messages.push(format!(
            "{location}.additionalProperties contains a conditional in an uncompiled schema-valued position"
        ));
    }
    if is_conditional_branch {
        audit_prop_schema_members(members, location, findings);
    }
    if let Some(condition) = members.get(keywords::IF) {
        audit_condition(condition, &format!("{location}.if"), 0, findings);
        for keyword in [keywords::THEN, keywords::ELSE] {
            if let Some(branch) = members.get(keyword) {
                audit_schema_conditionals(branch, &format!("{location}.{keyword}"), true, findings);
            }
        }
    }
    for keyword in [keywords::PROPERTIES, keywords::DEFINITIONS, keywords::PATTERN_PROPERTIES] {
        if let Some(children) = members.get(keyword).and_then(serde_json::Value::as_object) {
            for (name, child) in children {
                audit_schema_conditionals(
                    child,
                    &format!("{location}.{keyword}.{name}"),
                    is_conditional_branch,
                    findings,
                );
            }
        }
    }
    for keyword in
        [keywords::ITEMS, keywords::CONTAINS, keywords::PROPERTY_NAMES, keywords::NOT, keywords::ADDITIONAL_PROPERTIES]
    {
        if let Some(nested_schema) = members.get(keyword)
            && !(keyword == keywords::ITEMS && nested_schema.is_array())
        {
            audit_schema_conditionals(nested_schema, &format!("{location}.{keyword}"), is_conditional_branch, findings);
        }
    }
    if let Some(dependencies) = members.get(keywords::DEPENDENCIES).and_then(serde_json::Value::as_object) {
        for (trigger, dependency) in dependencies {
            if dependency.is_object() || dependency.is_boolean() {
                audit_schema_conditionals(
                    dependency,
                    &format!("{location}.dependencies.{trigger}"),
                    is_conditional_branch,
                    findings,
                );
            }
        }
    }
    for keyword in [keywords::ALL_OF, keywords::ANY_OF, keywords::ONE_OF, keywords::ITEMS] {
        if let Some(branches) = members.get(keyword).and_then(serde_json::Value::as_array) {
            for (index, branch) in branches.iter().enumerate() {
                audit_schema_conditionals(
                    branch,
                    &format!("{location}.{keyword}[{index}]"),
                    is_conditional_branch,
                    findings,
                );
            }
        }
    }
}

fn audit_condition(condition: &serde_json::Value, location: &str, depth: usize, findings: &mut ConditionalAudit) {
    if depth > MAX_CONDITIONAL_REFERENCE_DEPTH {
        findings.messages.push(format!("{location} exceeds conditional audit depth {MAX_CONDITIONAL_REFERENCE_DEPTH}"));
        return;
    }
    let members = match condition {
        serde_json::Value::Bool(_) => return,
        serde_json::Value::Object(members) => members,
        _ => {
            findings.reject(format!("{location} must be a JSON object or boolean"));
            return;
        }
    };
    if members.contains_key(keywords::REF) {
        return;
    }
    let unsupported: Vec<&str> = members
        .keys()
        .map(String::as_str)
        .filter(|key| {
            !keywords::COMPILE_CONDITION_SCHEMA_FIELDS.contains(key)
                && !keywords::CONDITION_VALUE_SCHEMA_FIELDS.contains(key)
                && !keywords::REF_ANNOTATION_KEYWORDS.contains(key)
        })
        .collect();
    if !unsupported.is_empty() {
        findings
            .messages
            .push(format!("{location} uses keywords the condition compiler does not represent: {unsupported:?}"));
    }
    let value_members: serde_json::Map<String, serde_json::Value> = members
        .iter()
        .filter(|(keyword, _)| keywords::CONDITION_VALUE_SCHEMA_FIELDS.contains(&keyword.as_str()))
        .map(|(keyword, value)| (keyword.clone(), value.clone()))
        .collect();
    audit_schema_conditionals(&serde_json::Value::Object(value_members), location, true, findings);
    if members.get(keywords::REQUIRED).is_some_and(|value| {
        value.as_array().is_none_or(|entries| {
            entries.iter().any(|entry| !entry.is_string())
                || entries.iter().enumerate().any(|(index, entry)| entries[..index].contains(entry))
        })
    }) {
        findings.reject(format!("{location}.required must be an array of unique strings"));
    }
    if members.get(keywords::TYPE).is_some_and(|value| !is_supported_property_type(value)) {
        findings.reject(format!(
            "{location}.type must name a supported type or a non-empty array of unique supported types"
        ));
    }
    if members.get(keywords::PROPERTIES).is_some_and(|value| !value.is_object()) {
        findings.reject(format!("{location}.properties must be an object"));
    }
    if let Some(properties) = members.get(keywords::PROPERTIES).and_then(serde_json::Value::as_object) {
        for (name, property_schema) in properties {
            if !property_schema.is_boolean() && !property_schema.is_object() {
                findings.reject(format!("{location}.properties.{name} must be a JSON Schema object or boolean"));
            }
            if property_schema.is_object() {
                audit_schema_conditionals(property_schema, &format!("{location}.properties.{name}"), true, findings);
            }
        }
    }
    for keyword in [keywords::ALL_OF, keywords::ANY_OF, keywords::ONE_OF] {
        match members.get(keyword) {
            Some(serde_json::Value::Array(sub_conditions)) if sub_conditions.is_empty() => {
                findings.reject(format!("{location}.{keyword} must be a non-empty array"));
            }
            Some(serde_json::Value::Array(sub_conditions)) => {
                for (index, sub_condition) in sub_conditions.iter().enumerate() {
                    audit_condition(sub_condition, &format!("{location}.{keyword}[{index}]"), depth + 1, findings);
                }
            }
            Some(_) => findings.reject(format!("{location}.{keyword} must be an array")),
            None => {}
        }
    }
    if let Some(negated) = members.get(keywords::NOT) {
        audit_condition(negated, &format!("{location}.not"), depth + 1, findings);
    }
}

/// Compiles a raw `type` keyword value into the [`PropType`] representation:
/// a single name, an array of names, or (for a malformed value the preflight
/// rejects on overlay input) the historical `"string"` fallback.
fn compile_prop_type(raw: &serde_json::Value) -> PropType {
    match raw {
        serde_json::Value::String(s) => PropType::Single(s.clone()),
        serde_json::Value::Array(a) => PropType::Multi(a.iter().filter_map(|v| v.as_str().map(String::from)).collect()),
        _ => PropType::Single("string".into()),
    }
}

/// Compiles a schema that applies to a value rather than a resource root.
/// Callers select draft-07 or overlay `$ref` sibling behavior explicitly.
pub fn compile_prop_schema(raw: &serde_json::Value, ref_siblings: RefSiblings) -> PropSchema {
    compile_prop_with(raw, ref_siblings)
}

fn compile_prop_with(raw: &serde_json::Value, ref_siblings: RefSiblings) -> PropSchema {
    let obj = match raw {
        serde_json::Value::Bool(boolean_schema) => {
            return PropSchema { boolean_schema: Some(*boolean_schema), ..Default::default() };
        }
        serde_json::Value::Object(object) => object,
        _ => return PropSchema::default(),
    };
    // When a $ref is present, compile it as the ref_name. Under
    // [`RefSiblings::Enforce`], represented sibling constraints beside the
    // reference are additionally compiled and merged at validation time via
    // `PropSchema::resolve`. Under [`RefSiblings::Ignore`] - draft-07
    // evaluation, used for bundled schemas - everything beside the reference is
    // dropped. Annotations beside a $ref are ignored either way.
    let diagnostic_rule = compile_diagnostic_rule(raw).map(Box::new);
    let raw_ref = obj.get(keywords::REF).and_then(|v| v.as_str());
    let ref_name = raw_ref.and_then(|ref_str| ref_str.strip_prefix(keywords::DEFINITIONS_REF_PREFIX).map(String::from));
    if raw_ref.is_some() && ref_siblings == RefSiblings::Ignore {
        return PropSchema { diagnostic_rule, ref_name, ..Default::default() };
    }
    // If the property is $ref-only (no other constraint keywords), return early.
    if ref_name.is_some() {
        let has_constraint_siblings = obj.keys().any(|key| {
            key != keywords::REF
                && key != keywords::DIAGNOSTIC_RULE
                && !keywords::REF_ANNOTATION_KEYWORDS.contains(&key.as_str())
                && key != keywords::RELATIONSHIP_REF
        });
        if !has_constraint_siblings {
            return PropSchema { diagnostic_rule, ref_name, ..Default::default() };
        }
    }

    let prop_type = obj.get(keywords::TYPE).map(compile_prop_type);
    let mut sub_props = BTreeMap::new();
    if let Some(p) = obj.get(keywords::PROPERTIES).and_then(|v| v.as_object()) {
        for (k, v) in p {
            sub_props.insert(k.clone(), compile_prop_with(v, ref_siblings));
        }
    }
    let mut pat_props = BTreeMap::new();
    if let Some(p) = obj.get(keywords::PATTERN_PROPERTIES).and_then(|v| v.as_object()) {
        for (k, v) in p {
            pat_props.insert(k.clone(), compile_prop_with(v, ref_siblings));
        }
    }
    let items = obj.get(keywords::ITEMS).map(|value| Box::new(compile_prop_with(value, ref_siblings)));
    let contains = obj.get(keywords::CONTAINS).map(|value| Box::new(compile_prop_with(value, ref_siblings)));
    let property_names =
        obj.get(keywords::PROPERTY_NAMES).map(|value| Box::new(compile_prop_with(value, ref_siblings)));

    // Compile draft-07 `dependencies` array-form into dependent_required.
    let mut dep_req = str_map(obj.get(keywords::DEPENDENT_REQUIRED).cloned().as_ref());
    if let Some(deps_obj) = obj.get(keywords::DEPENDENCIES).and_then(|v| v.as_object()) {
        for (trigger, value) in deps_obj {
            if let Some(arr) = value.as_array() {
                let names: Vec<String> = arr.iter().filter_map(|v| v.as_str().map(String::from)).collect();
                if !names.is_empty() {
                    dep_req.entry(trigger.clone()).or_default().extend(names);
                }
            }
        }
    }
    // Deduplicate dependency arrays.
    for deps in dep_req.values_mut() {
        deps.sort();
        deps.dedup();
    }

    // Compile direct if/then/else at property level.
    let mut if_then_else = Vec::new();
    if obj.get(keywords::IF).is_some()
        && let Some(ite) = compile_if_then_else(raw, ref_siblings, ConditionalSource::Direct)
    {
        if_then_else.push(ite);
    }

    // Compile allOf, splitting conditionals.
    let mut all_of_branches = Vec::new();
    if let Some(arr) = obj.get(keywords::ALL_OF).and_then(|v| v.as_array()) {
        for item in arr {
            if is_conditional_conjunct(item, ref_siblings) {
                if let Some(ite) = compile_if_then_else(item, ref_siblings, ConditionalSource::AllOf) {
                    if_then_else.push(ite);
                }
                if let Some(siblings) = compile_conditional_siblings(item, ref_siblings) {
                    all_of_branches.push(siblings);
                }
            } else {
                all_of_branches.push(compile_sub(item, ref_siblings));
            }
        }
    }

    let negated_schema = obj.get(keywords::NOT);
    let scalar_exclusion = negated_schema.and_then(|value| value.as_object()).filter(|negated| {
        negated.keys().all(|key| {
            matches!(key.as_str(), keywords::ENUM | keywords::CONST)
                || keywords::REF_ANNOTATION_KEYWORDS.contains(&key.as_str())
        }) && (negated.contains_key(keywords::ENUM) ^ negated.contains_key(keywords::CONST))
    });
    let not_enum = scalar_exclusion
        .map(|negated| {
            negated
                .get(keywords::ENUM)
                .and_then(|value| value.as_array())
                .cloned()
                .or_else(|| negated.get(keywords::CONST).cloned().map(|value| vec![value]))
                .unwrap_or_default()
        })
        .unwrap_or_default();
    let not_schema = negated_schema
        .filter(|_| scalar_exclusion.is_none())
        .map(|value| Box::new(compile_prop_with(value, ref_siblings)));

    let mut compiled = PropSchema {
        diagnostic_rule,
        boolean_schema: None,
        ref_name,
        prop_type,
        enum_values: obj.get(keywords::ENUM).and_then(|v| v.as_array()).cloned().unwrap_or_default(),
        enum_case_insensitive: obj
            .get(keywords::ENUM_CASE_INSENSITIVE)
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default(),
        not_enum,
        not_schema,
        contains,
        property_names,
        const_value: obj.get(keywords::CONST).cloned(),
        pattern: obj.get(keywords::PATTERN).and_then(|v| v.as_str()).map(String::from),
        minimum: obj.get(keywords::MINIMUM).and_then(|v| v.as_f64()),
        maximum: obj.get(keywords::MAXIMUM).and_then(|v| v.as_f64()),
        exclusive_minimum: obj.get(keywords::EXCLUSIVE_MINIMUM).and_then(|v| v.as_f64()),
        exclusive_maximum: obj.get(keywords::EXCLUSIVE_MAXIMUM).and_then(|v| v.as_f64()),
        multiple_of: obj.get(keywords::MULTIPLE_OF).and_then(|v| v.as_f64()),
        min_length: obj.get(keywords::MIN_LENGTH).and_then(|v| v.as_u64()),
        max_length: obj.get(keywords::MAX_LENGTH).and_then(|v| v.as_u64()),
        min_items: obj.get(keywords::MIN_ITEMS).and_then(|v| v.as_u64()),
        max_items: obj.get(keywords::MAX_ITEMS).and_then(|v| v.as_u64()),
        unique_items: obj.get(keywords::UNIQUE_ITEMS).and_then(|v| v.as_bool()),
        unique_keys: obj.get(keywords::UNIQUE_KEYS).map(|keys| str_arr(Some(keys)).into_boxed_slice()),
        min_properties: obj.get(keywords::MIN_PROPERTIES).and_then(|v| v.as_u64()),
        max_properties: obj.get(keywords::MAX_PROPERTIES).and_then(|v| v.as_u64()),
        format: obj.get(keywords::FORMAT).and_then(|v| v.as_str()).map(String::from),
        properties: sub_props,
        required: str_arr(obj.get(keywords::REQUIRED).cloned().as_ref()),
        additional_properties: obj.get(keywords::ADDITIONAL_PROPERTIES).and_then(|v| v.as_bool()),
        pattern_properties: pat_props,
        items,
        all_of: all_of_branches,
        any_of: compile_subs(obj.get(keywords::ANY_OF).cloned().as_ref(), ref_siblings),
        one_of: compile_subs(obj.get(keywords::ONE_OF).cloned().as_ref(), ref_siblings),
        if_then_else,
        dependent_required: dep_req,
        dependent_excluded: str_map(obj.get(keywords::DEPENDENT_EXCLUDED).cloned().as_ref()),
        schema_dependencies: compile_schema_dependencies(raw, ref_siblings),
        required_or: str_arr(obj.get(keywords::REQUIRED_OR).cloned().as_ref()),
        required_xor: str_arr(obj.get(keywords::REQUIRED_XOR).cloned().as_ref()),
    };
    if let Some(rule) = compiled.diagnostic_rule.clone() {
        propagate_diagnostic_rule(&mut compiled, &rule);
    }
    compiled
}

fn compile_sub(raw: &serde_json::Value, ref_siblings: RefSiblings) -> SubSchema {
    compile_prop_with(raw, ref_siblings)
}

fn compile_subs(val: Option<&serde_json::Value>, ref_siblings: RefSiblings) -> Vec<SubSchema> {
    let Some(arr) = val.and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    arr.iter().map(|entry| compile_sub(entry, ref_siblings)).collect()
}

fn str_arr(val: Option<&serde_json::Value>) -> Vec<String> {
    val.and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect())
        .unwrap_or_default()
}

fn str_map(val: Option<&serde_json::Value>) -> BTreeMap<String, Vec<String>> {
    val.and_then(|v| v.as_object())
        .map(|m| m.iter().map(|(k, v)| (k.clone(), str_arr(Some(v)))).collect())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn compiles_properties_definitions_and_refs() {
        let compiled = compile_schema(
            "AWS::Test::T",
            &json!({
                "properties": {
                    "Name": { "type": "string", "pattern": "^a", "minLength": 1 },
                    "Cfg": { "$ref": "#/definitions/Config" },
                    "Kinds": { "type": ["string", "null"] }
                },
                "definitions": {
                    "Config": {
                        "type": "object",
                        "required": ["Inner"],
                        "requiredOr": ["First", "Second"],
                        "requiredXor": ["Left", "Right"]
                    }
                },
                "required": ["Name"],
                "additionalProperties": false
            }),
        );
        assert_eq!(compiled.type_name, "AWS::Test::T");
        assert_eq!(compiled.required, vec!["Name".to_string()]);
        assert_eq!(compiled.additional_properties, Some(false));
        assert_eq!(compiled.properties["Cfg"].ref_name.as_deref(), Some("Config"));
        assert_eq!(compiled.definitions["Config"].required, vec!["Inner".to_string()]);
        assert_eq!(compiled.definitions["Config"].required_or, vec!["First".to_string(), "Second".to_string()]);
        assert_eq!(compiled.definitions["Config"].required_xor, vec!["Left".to_string(), "Right".to_string()]);
        assert_eq!(compiled.properties["Name"].pattern.as_deref(), Some("^a"));
        assert_eq!(compiled.properties["Name"].min_length, Some(1));
        match compiled.properties["Kinds"].prop_type.as_ref().expect("a multi type is compiled") {
            PropType::Multi(names) => assert_eq!(names, &vec!["string".to_string(), "null".to_string()]),
            PropType::Single(name) => panic!("expected a multi type, got {name}"),
        }
    }

    #[test]
    fn converts_property_pointer_paths_to_dot_notation() {
        let compiled = compile_schema(
            "AWS::Test::T",
            &json!({
                "readOnlyProperties": ["/properties/Arn", "/properties/Nested/Id"],
                "writeOnlyProperties": ["/properties/Secret"],
                "createOnlyProperties": ["/properties/Name"],
                "deprecatedProperties": ["/properties/Old"],
                "conditionalCreateOnlyProperties": ["/properties/Maybe"],
                "primaryIdentifier": ["/properties/Name"]
            }),
        );
        assert_eq!(compiled.read_only_properties, vec!["Arn".to_string(), "Nested.Id".to_string()]);
        assert_eq!(compiled.write_only_properties, vec!["Secret".to_string()]);
        assert_eq!(compiled.create_only_properties, vec!["Name".to_string()]);
        assert_eq!(compiled.deprecated_properties, vec!["Old".to_string()]);
        assert_eq!(compiled.conditional_create_only_properties, vec!["Maybe".to_string()]);
        assert_eq!(compiled.primary_identifier, vec!["Name".to_string()]);
    }

    #[test]
    fn splits_all_of_into_plain_and_conditional_entries() {
        let compiled = compile_schema(
            "AWS::Test::T",
            &json!({
                "allOf": [
                    { "required": ["Plain"] },
                    { "if": { "properties": { "A": { "enum": ["x"] } } }, "then": { "required": ["B"] } },
                    { "if": { "properties": { "A": { "enum": ["y"] } } } }
                ]
            }),
        );
        assert_eq!(compiled.all_of.len(), 1, "plain entries stay in all_of");
        assert_eq!(compiled.all_of[0].required, vec!["Plain".to_string()]);
        assert_eq!(compiled.if_then_else.len(), 1, "an if with neither then nor else is dropped");
        assert_eq!(compiled.if_then_else[0].then_schema.as_ref().expect("then branch").required, vec!["B".to_string()]);
    }

    #[test]
    fn array_key_tuples_round_trip_without_rejecting_deployable_ecs_environments() {
        let raw = json!({"properties": {"Orders": {
            "uniqueKeys": ["Service", "Action"], "allOf": [{"uniqueKeys": ["Order"]}]
        }}, "definitions": {"ContainerDefinition": {"properties": {"Environment": {"uniqueKeys": ["Name"]}}}}});
        let compiled = compile_schema_with("AWS::ECS::TaskDefinition", &raw, RefSiblings::Ignore);
        let encoded = serde_json::to_value(compiled).unwrap();
        assert_eq!(encoded["properties"]["Orders"]["unique_keys"], json!(["Service", "Action"]));
        assert_eq!(encoded["properties"]["Orders"]["all_of"][0]["unique_keys"], json!(["Order"]));
        assert!(
            encoded["definitions"]["ContainerDefinition"]["properties"]["Environment"].get("unique_keys").is_none()
        );
        let other = compile_schema("Acme::Service::Resource", &raw);
        assert_eq!(
            other.definitions["ContainerDefinition"].properties["Environment"].unique_keys.as_deref().unwrap(),
            ["Name"]
        );
    }

    #[test]
    fn preserves_unique_items_presence() {
        let compiled = compile_schema(
            "AWS::Test::T",
            &json!({
                "properties": {
                    "Strict": { "type": "array", "uniqueItems": true },
                    "Relaxed": { "type": "array", "uniqueItems": false },
                    "Silent": { "type": "array" }
                }
            }),
        );
        assert_eq!(compiled.properties["Strict"].unique_items, Some(true));
        assert_eq!(
            compiled.properties["Relaxed"].unique_items,
            Some(false),
            "an explicit false must be distinguishable from an omitted keyword"
        );
        assert_eq!(compiled.properties["Silent"].unique_items, None);
    }

    #[test]
    fn unique_items_serialization_only_emits_true() {
        // The committed `compiled_schemas.json` was produced when this field was a
        // plain bool that was skipped unless true; the encoding must not change.
        let compiled = compile_schema(
            "AWS::Test::T",
            &json!({
                "properties": {
                    "Strict": { "uniqueItems": true },
                    "Relaxed": { "uniqueItems": false },
                    "Silent": {}
                }
            }),
        );
        let json = serde_json::to_value(&compiled).expect("a compiled schema serializes");
        let properties = json.get("properties").and_then(|v| v.as_object()).expect("properties are serialized");
        assert_eq!(properties["Strict"].get("unique_items"), Some(&json!(true)));
        assert!(properties["Relaxed"].get("unique_items").is_none(), "explicit false must be omitted");
        assert!(properties["Silent"].get("unique_items").is_none(), "an absent keyword must be omitted");
    }

    #[test]
    fn compiles_both_enum_representations_and_constraint_keywords() {
        let compiled = compile_schema(
            "AWS::Test::T",
            &json!({
                "properties": {
                    "Exact": { "enum": ["a", "b"] },
                    "Insensitive": { "enumCaseInsensitive": ["a", "b"] },
                    "Excluded": { "not": { "enum": ["bad"] } },
                    "ExcludedConst": { "not": { "const": "bad" } },
                    "Fixed": { "const": 7 }
                },
                "dependentRequired": { "A": ["B"] },
                "dependentExcluded": { "C": ["D"] },
                "requiredOr": ["A", "B"],
                "requiredXor": ["C", "D"]
            }),
        );
        assert_eq!(compiled.properties["Exact"].enum_values, vec![json!("a"), json!("b")]);
        assert_eq!(compiled.properties["Insensitive"].enum_case_insensitive, vec![json!("a"), json!("b")]);
        assert_eq!(compiled.properties["Excluded"].not_enum, vec![json!("bad")]);
        assert_eq!(compiled.properties["ExcludedConst"].not_enum, vec![json!("bad")]);
        assert_eq!(compiled.properties["Fixed"].const_value, Some(json!(7)));
        assert_eq!(compiled.dependent_required.get("A"), Some(&vec!["B".to_string()]));
        assert_eq!(compiled.dependent_excluded.get("C"), Some(&vec!["D".to_string()]));
        assert_eq!(compiled.required_or, vec!["A".to_string(), "B".to_string()]);
        assert_eq!(compiled.required_xor, vec!["C".to_string(), "D".to_string()]);
    }

    #[test]
    fn compiles_nested_properties_items_and_pattern_properties() {
        let compiled = compile_schema(
            "AWS::Test::T",
            &json!({
                "properties": {
                    "Cfg": { "type": "object", "properties": { "Inner": { "type": "string" } } },
                    "Arr": { "type": "array", "items": { "type": "string", "maxLength": 3 } },
                    "Map": { "type": "object", "patternProperties": { "^k$": { "type": "integer" } } }
                }
            }),
        );
        assert!(compiled.properties["Cfg"].properties["Inner"].prop_type.is_some(), "nested type is compiled");
        assert_eq!(compiled.properties["Arr"].items.as_ref().expect("items").max_length, Some(3));
        assert!(compiled.properties["Map"].pattern_properties.contains_key("^k$"));
    }

    // ─── Vocabulary pinning tests ───────────────────────────────────────────

    #[test]
    fn compile_sub_compiles_all_prop_schema_fields() {
        // compile_sub delegates to compile_prop, so a composition branch
        // can carry every constraint a property can.
        let sub = compile_sub(
            &json!({
                "required": ["A"],
                "properties": { "P": { "type": "string" } },
                "additionalProperties": false,
                "dependentRequired": { "A": ["B"] },
                "dependentExcluded": { "C": ["D"] },
                "type": "object",
                "enum": ["x"],
                "pattern": "^a",
                "minimum": 1.0,
                "multipleOf": 5.0,
                "minLength": 2,
                "anyOf": [{ "required": ["Z"] }]
            }),
            RefSiblings::Enforce,
        );
        assert_eq!(sub.required, vec!["A".to_string()]);
        assert!(sub.properties.contains_key("P"));
        assert_eq!(sub.additional_properties, Some(false));
        assert_eq!(sub.dependent_required.get("A"), Some(&vec!["B".to_string()]));
        assert_eq!(sub.dependent_excluded.get("C"), Some(&vec!["D".to_string()]));
        assert!(sub.prop_type.is_some());
        assert_eq!(sub.enum_values, vec![json!("x")]);
        assert_eq!(sub.pattern.as_deref(), Some("^a"));
        assert_eq!(sub.minimum, Some(1.0));
        assert_eq!(sub.multiple_of, Some(5.0));
        assert_eq!(sub.min_length, Some(2));
        assert_eq!(sub.any_of.len(), 1);
    }

    #[test]
    fn compile_condition_schema_fields_matches_behavior() {
        // Every keyword listed in COMPILE_CONDITION_SCHEMA_FIELDS must produce a
        // non-default ConditionSchema when supplied.
        let cond = compile_condition_schema(
            &json!({
                "properties": { "A": { "enum": ["x"] } },
                "required": ["A"],
                "type": "object",
                "maximum": 60,
                "allOf": [{ "required": ["E"] }],
                "anyOf": [{ "properties": { "B": { "enum": ["y"] } } }],
                "oneOf": [{ "required": ["C"] }, { "properties": { "C": false } }],
                "not": { "required": ["D"] }
            }),
            RefSiblings::Enforce,
        );
        assert!(cond.properties.contains_key("A"));
        assert_eq!(cond.required, vec!["A".to_string()]);
        assert_eq!(cond.all_of.len(), 1);
        assert_eq!(cond.any_of.len(), 1);
        assert_eq!(cond.one_of.len(), 2);
        assert_eq!(
            cond.one_of[1].absent,
            vec!["C".to_string()],
            "a `false` property schema means the property is absent"
        );
        assert_eq!(cond.not.as_ref().map(|negated| negated.required.clone()), Some(vec!["D".to_string()]));
        assert!(cond.prop_type.is_some(), "the condition's type must be compiled");
        assert_eq!(cond.value_schema.as_ref().and_then(|schema| schema.maximum), Some(60.0));
        assert_eq!(
            keywords::COMPILE_CONDITION_SCHEMA_FIELDS,
            &[
                keywords::PROPERTIES,
                keywords::REQUIRED,
                keywords::TYPE,
                keywords::ALL_OF,
                keywords::ANY_OF,
                keywords::ONE_OF,
                keywords::NOT
            ]
        );
    }

    #[test]
    fn negated_property_pair_compiles_to_conditional_exclusions() {
        let compiled = compile_schema(
            "AWS::Test::NetworkInterface",
            &json!({
                "properties": {
                    "Ipv6AddressCount": { "type": "integer" },
                    "Ipv6Addresses": { "type": "array" }
                },
                "allOf": [{
                    "not": {
                        "properties": {
                            "Ipv6AddressCount": { "minimum": 1, "type": "integer" },
                            "Ipv6Addresses": { "minItems": 1, "type": "array" }
                        },
                        "required": ["Ipv6AddressCount", "Ipv6Addresses"]
                    }
                }]
            }),
        );

        assert!(compiled.all_of.is_empty(), "the negated pair must not compile to an empty allOf branch");
        assert_eq!(compiled.if_then_else.len(), 1);
        let conditional = &compiled.if_then_else[0];
        assert_eq!(conditional.condition.required, vec!["Ipv6AddressCount".to_string(), "Ipv6Addresses".to_string()]);
        assert_eq!(conditional.condition.properties["Ipv6AddressCount"].minimum, Some(1.0));
        assert_eq!(conditional.condition.properties["Ipv6Addresses"].min_items, Some(1));
        let exclusions = &conditional.then_schema.as_ref().expect("the matching pair is excluded").dependent_excluded;
        assert_eq!(exclusions["Ipv6AddressCount"], vec!["Ipv6Addresses".to_string()]);
        assert_eq!(exclusions["Ipv6Addresses"], vec!["Ipv6AddressCount".to_string()]);

        let serialized = serde_json::to_string(&compiled).expect("the compiled schema serializes");
        assert!(!serialized.contains(r#""all_of":[{}]"#));
    }

    #[test]
    fn negated_and_exclusive_conditions_survive_compilation() {
        let compiled = compile_schema(
            "AWS::Test::Domain",
            &json!({
                "properties": { "Domain": { "type": "string" }, "CustomDomainConfig": { "type": "object" } },
                "allOf": [
                    {
                        "if": { "not": { "required": ["CustomDomainConfig"] } },
                        "then": { "properties": { "Domain": { "pattern": "^[a-z0-9-]+$" } } }
                    },
                    {
                        "if": { "oneOf": [
                            { "properties": { "Type": { "const": "application" } }, "required": ["Type"] },
                            { "properties": { "Type": false } }
                        ] },
                        "then": { "properties": { "Subnets": { "minItems": 2 } } }
                    }
                ]
            }),
        );
        let negated = compiled.if_then_else[0].condition.not.as_ref().expect("`not` is compiled");
        assert_eq!(negated.required, vec!["CustomDomainConfig".to_string()]);
        let exclusive = &compiled.if_then_else[1].condition.one_of;
        assert_eq!(exclusive.len(), 2);
        assert!(exclusive[0].properties.contains_key("Type"));
        assert_eq!(exclusive[1].absent, vec!["Type".to_string()]);
    }

    #[test]
    fn root_conditional_audit_accepts_the_supported_grammar() {
        let schema = json!({
            "allOf": [
                { "if": { "allOf": [{ "required": ["A"] }, { "not": { "required": ["B"] } }] }, "then": {} },
                { "if": { "required": ["A"] }, "then": {} },
                { "if": { "not": { "required": ["B"] } }, "then": {} },
                { "if": { "oneOf": [{ "properties": { "T": { "const": "x" } }, "required": ["T"] }, { "properties": { "T": false } }] }, "then": {} },
                { "if": { "anyOf": [{ "required": ["C"] }], "description": "annotation" }, "then": {} },
                { "properties": { "Plain": { "type": "string" } } }
            ]
        });
        assert!(unsupported_root_conditionals("AWS::Test::T", &schema).is_empty());
    }

    #[test]
    fn root_conditional_audit_accepts_empty_and_scalar_value_conditions() {
        let schema = json!({
            "allOf": [
                { "if": { "minimum": 1 }, "then": {} },
                { "if": { "description": "always true" }, "then": {} },
                { "if": { "oneOf": [{ "maximum": 60 }] }, "then": {} }
            ]
        });

        assert!(unsupported_root_conditionals("AWS::Test::T", &schema).is_empty());
        let compiled = compile_schema("AWS::Test::T", &schema);
        assert_eq!(
            compiled.if_then_else[0].condition.value_schema.as_ref().and_then(|schema| schema.minimum),
            Some(1.0)
        );
        assert_eq!(compiled.if_then_else[1].condition.constant, Some(true));
        assert_eq!(
            compiled.if_then_else[2].condition.one_of[0].value_schema.as_ref().and_then(|schema| schema.maximum),
            Some(60.0)
        );
    }

    #[test]
    fn closed_condition_preserves_declared_names_for_additional_properties() {
        let condition = compile_condition_schema(
            &json!({
                "properties": {"Mode": {"const": "enabled"}, "Removed": false},
                "patternProperties": {"^Tag": {"type": "string"}},
                "additionalProperties": false
            }),
            RefSiblings::Ignore,
        );

        let value = condition.value_schema.expect("closed object has a value constraint");
        assert_eq!(value.additional_properties, Some(false));
        assert_eq!(value.properties.keys().map(String::as_str).collect::<Vec<_>>(), ["Mode", "Removed"]);
        assert!(value.pattern_properties.contains_key("^Tag"));
        assert_eq!(condition.properties["Mode"].const_value, Some(json!("enabled")));
        assert_eq!(condition.absent, ["Removed"]);
    }

    #[test]
    fn direct_root_conditional_is_compiled_and_audited() {
        let schema = json!({
            "properties": {
                "Mode": { "type": "string" },
                "Limit": { "type": "integer" }
            },
            "if": {
                "properties": { "Mode": { "const": "strict" } },
                "required": ["Mode"]
            },
            "then": { "properties": { "Limit": { "maximum": 1 } } }
        });

        assert!(unsupported_root_conditionals("AWS::Test::T", &schema).is_empty());
        let compiled = compile_schema_with("AWS::Test::T", &schema, RefSiblings::Ignore);
        assert_eq!(compiled.if_then_else.len(), 1);
        assert_eq!(compiled.if_then_else[0].source, Some(ConditionalSource::Direct));
        assert_eq!(
            compiled.if_then_else[0]
                .then_schema
                .as_ref()
                .and_then(|branch| branch.properties.get("Limit"))
                .and_then(|property| property.maximum),
            Some(1.0)
        );
    }

    #[test]
    fn conditional_all_of_preserves_nonconditional_siblings() {
        let schema = json!({
            "allOf": [{
                "required": ["AlwaysRequired"],
                "properties": { "AlwaysRequired": { "minLength": 1 } },
                "if": { "required": ["Mode"] },
                "then": { "required": ["ConditionalRequired"] }
            }]
        });

        assert!(unsupported_root_conditionals("AWS::Test::T", &schema).is_empty());
        let compiled = compile_schema_with("AWS::Test::T", &schema, RefSiblings::Ignore);

        assert_eq!(compiled.if_then_else.len(), 1);
        assert_eq!(compiled.if_then_else[0].source, Some(ConditionalSource::AllOf));
        assert_eq!(compiled.all_of.len(), 1);
        let decoded: CompiledSchema = serde_json::from_slice(&serde_json::to_vec(&compiled).unwrap()).unwrap();
        assert_eq!(decoded.if_then_else[0].source, Some(ConditionalSource::AllOf));
        assert_eq!(compiled.all_of[0].required, ["AlwaysRequired"]);
        assert_eq!(compiled.all_of[0].properties["AlwaysRequired"].min_length, Some(1));
    }

    #[test]
    fn diagnostic_rule_metadata_follows_conditional_and_composition_fragments() {
        let schema = json!({
            "allOf": [
                {
                    "if": { "required": ["Mode"] },
                    "then": { "required": ["Value"] },
                    (keywords::DIAGNOSTIC_RULE): { "ruleId": "E3615", "allMatches": false }
                },
                {
                    "required": ["Other"],
                    "allOf": [{
                        "if": { "required": ["Mode"] },
                        "then": {
                            "properties": {
                                "Nested": {
                                    "if": { "maximum": 10 },
                                    "then": { "const": 10 }
                                }
                            }
                        }
                    }],
                    (keywords::DIAGNOSTIC_RULE): { "ruleId": "E3046", "allMatches": true }
                }
            ]
        });

        let compiled = compile_schema_with("AWS::Test::T", &schema, RefSiblings::Ignore);

        let conditional_rule = compiled.if_then_else[0].diagnostic_rule.as_ref().unwrap();
        assert_eq!(conditional_rule.rule_id, "E3615");
        assert!(!conditional_rule.all_matches);
        let composition_rule = compiled.all_of[0].diagnostic_rule.as_ref().unwrap();
        assert_eq!(composition_rule.rule_id, "E3046");
        assert!(composition_rule.all_matches);
        let nested_conditional = &compiled.all_of[0].if_then_else[0];
        assert_eq!(nested_conditional.diagnostic_rule.as_ref().map(|rule| rule.rule_id.as_str()), Some("E3046"));
        let deeply_nested = &nested_conditional.then_schema.as_ref().unwrap().properties["Nested"].if_then_else[0];
        assert_eq!(deeply_nested.diagnostic_rule.as_ref().map(|rule| rule.rule_id.as_str()), Some("E3046"));
    }

    #[test]
    fn conditional_value_references_are_checked_and_follow_the_bundled_schema_dialect() {
        let schema = json!({
            "definitions":{"Selector":{"const":"enabled"}},
            "if":{"$ref":"#/definitions/Selector", "required":["IgnoredSibling"]},
            "then":{"required":["Mode"]}
        });
        assert!(unsupported_root_conditionals("AWS::Test::T", &schema).is_empty());
        let compiled = compile_schema_with("AWS::Test::T", &schema, RefSiblings::Ignore);
        let condition = &compiled.if_then_else[0].condition;
        assert!(condition.required.is_empty());
        assert_eq!(condition.value_schema.as_ref().unwrap().ref_name.as_deref(), Some("Selector"));
        for predicate in [json!({"$ref":"#/definitions/Missing"}), json!({"contains":{"$ref":"#/definitions/Missing"}})]
        {
            let missing = json!({"if":predicate, "then":{"required":["Mode"]}});
            assert!(
                unsupported_root_conditionals("AWS::Test::T", &missing)
                    .iter()
                    .any(|message| message.contains("references missing definition 'Missing'"))
            );
        }
    }

    #[test]
    fn bundled_all_of_reference_ignores_conditional_siblings_at_both_compilation_sites() {
        let reference = json!({"$ref":"#/definitions/Allowed", "if":{"futureSelector":true}, "then":false});
        let schema = json!({
            "definitions":{"Allowed":{"type":"string"}},
            "allOf":[reference],
            "properties":{"Nested":{"allOf":[reference]}},
            "if":{"$ref":"#/definitions/Allowed", "futureSelector":true},
            "then":{"$ref":"#/definitions/Allowed", "minLength":"ignored"}
        });
        assert!(unsupported_root_conditionals("AWS::Test::T", &schema).is_empty());
        let bundled = compile_schema_with("AWS::Test::T", &schema, RefSiblings::Ignore);
        assert_eq!(bundled.if_then_else.len(), 1);
        assert!(bundled.properties["Nested"].if_then_else.is_empty());
        for branch in [&bundled.all_of[0], &bundled.properties["Nested"].all_of[0]] {
            assert_eq!(branch.ref_name.as_deref(), Some("Allowed"));
        }
        let overlay = compile_schema_with("AWS::Test::T", &schema, RefSiblings::Enforce);
        assert_eq!(overlay.if_then_else.len(), 2);
        assert_eq!(overlay.properties["Nested"].if_then_else.len(), 1);
    }

    #[test]
    fn invalid_conditional_types_and_references_fail_admission() {
        for value in [json!(""), json!("typo"), json!(["string", "unknown"]), json!(["string", "string"])] {
            for schema in [json!({"if":{"type":value},"then":false}), json!({"if":true,"then":{"type":value}})] {
                assert!(audit_conditionals("AWS::Test::T", &schema, &schema).invalid, "{schema}");
            }
        }
        for reference in [json!(false), json!("#/definitions/Missing")] {
            let schema = json!({"allOf":[{"$ref":reference, "if":true, "then":false}]});
            assert!(audit_conditionals("AWS::Test::T", &schema, &schema).invalid, "{schema}");
        }
    }

    #[test]
    fn root_admission_checks_object_assertions_only_at_the_resource_boundary() {
        let child =
            json!({"not":{"required":["Missing"]}, "minProperties":2, "patternProperties":{"^X":{"type":"number"}}});
        let mut schema = json!({"type":"RESOURCE", "properties":{"Nested":child}, "allOf":[child]});
        assert!(audit_resource_schema("Widget", &schema).messages.is_empty());
        assert!(audit_conditionals("Widget.allOf[0]", &child, &schema).messages.is_empty());
        schema["type"] = json!(["object", "string"]);
        assert!(audit_resource_schema("Widget", &schema).messages.is_empty());
        for (key, value) in [
            ("minProperties", json!(-1)),
            ("not", json!(3)),
            ("type", json!("string")),
            ("additionalProperties", json!(null)),
            ("patternProperties", json!({"^X":7})),
        ] {
            let mut malformed = schema.clone();
            malformed[key] = value;
            assert!(audit_resource_schema("Widget", &malformed).invalid, "{malformed}");
        }
        let reference = json!({"$ref":"#/definitions/Node", "definitions":{"Node":{}}, "type":42});
        let audit = audit_resource_schema("Widget", &reference);
        assert!(!audit.invalid);
        assert_eq!(audit.messages, ["Widget.$ref has no representation at the resource schema root"]);
    }

    #[test]
    fn only_the_shipped_custom_resource_dynamic_properties_are_admitted() {
        let resource = "AWS::CloudFormation::CustomResource";
        let mut schema = json!({"additionalProperties":false,
            "patternProperties":{".*":{"type":["string","integer","number","array","object"]}}});
        assert!(audit_resource_schema(resource, &schema).messages.is_empty());
        assert!(!audit_resource_schema("AWS::Test::Other", &schema).messages.is_empty());
        schema["additionalProperties"] = json!(true);
        assert!(!audit_resource_schema(resource, &schema).messages.is_empty());
        schema["additionalProperties"] = json!(false);
        schema["patternProperties"][".*"]["type"] = json!("string");
        assert!(!audit_resource_schema(resource, &schema).messages.is_empty());
        schema.as_object_mut().unwrap().remove("patternProperties");
        assert!(!audit_resource_schema(resource, &schema).messages.is_empty());
    }

    #[test]
    fn ordinary_reference_admission_distinguishes_unknown_forms_from_broken_targets() {
        let mut schema = json!({
            "definitions":{"Node":{"properties":{"Next":{"$ref":"#/definitions/Node"}}}},
            "properties":{"Source":{"items":{"$ref":"#/definitions/Node", "then":{"$ref":"#/definitions/Missing"}}}}
        });
        assert!(audit_conditionals("Widget", &schema, &schema).messages.is_empty());
        for (reference, invalid) in [
            (json!("other.json#/definitions/Node"), false),
            (json!("#/definitions/Node/properties/Next"), false),
            (json!("#/missing~1field"), true),
            (json!("#/definitions/Node/properties/Missing"), true),
            (json!("#/definitions/Node/properties/Next/$ref"), true),
            (json!("#/definitions/Missing"), true),
            (json!("#/definitions/Node~2"), true),
            (json!("other%2.json"), true),
            (json!(42), true),
        ] {
            schema["properties"]["Source"]["items"]["$ref"] = reference.clone();
            let audit = audit_conditionals("Widget", &schema, &schema);
            assert_eq!(audit.invalid, invalid, "{reference}: {:?}", audit.messages);
            assert_eq!(audit.messages.len(), 1, "{reference}: {:?}", audit.messages);
            assert!(audit.messages[0].contains("properties.Source.items"), "{:?}", audit.messages);
        }
    }

    #[test]
    fn conditional_audit_rejects_unsupported_and_missing_references() {
        let schema = json!({
            "definitions": {
                "Supported": { "format": "uri" },
                "SupportedPredicate": { "contains": { "const": "x" } }
            },
            "allOf": [
                {
                    "if": { "required": ["Mode"] },
                    "then": { "properties": { "Value": { "$ref": "other.json#/Value" } } }
                },
                {
                    "if": { "required": ["Mode"] },
                    "then": { "properties": { "Value": { "$ref": "#/definitions/Missing" } } }
                },
                {
                    "if": { "required": ["Mode"] },
                    "then": { "properties": { "Value": { "$ref": "#/definitions/Supported" } } }
                },
                {
                    "if": {
                        "anyOf": [{
                            "properties": { "Selector": { "$ref": "#/definitions/SupportedPredicate" } }
                        }]
                    },
                    "then": {}
                }
            ]
        });

        let findings = unsupported_root_conditionals("AWS::Test::T", &schema);
        for expected in ["unsupported reference", "missing definition"] {
            assert!(findings.iter().any(|finding| finding.contains(expected)), "missing {expected}: {findings:?}");
        }
        assert!(
            findings.iter().all(|finding| !finding.contains("Supported") && !finding.contains("contains")),
            "represented referenced constraints must pass conditional preflight: {findings:?}"
        );
    }

    #[test]
    fn conditional_audit_bounds_nested_logical_conditions() {
        let mut condition = json!({ "required": ["Mode"] });
        for _ in 0..=MAX_CONDITIONAL_REFERENCE_DEPTH {
            condition = json!({ "not": condition });
        }
        let schema = json!({ "if": condition, "then": {} });

        let findings = unsupported_root_conditionals("AWS::Test::T", &schema);
        assert!(findings.iter().any(|finding| finding.contains("exceeds conditional audit depth")), "{findings:?}");
    }

    #[test]
    fn conditional_reference_audit_memoizes_shared_definition_graphs_and_bounds_depth() {
        let mut definitions = serde_json::Map::new();
        definitions.insert("Leaf".to_string(), json!({ "format": "uri" }));
        for index in (0..70).rev() {
            let target = if index == 69 { "Leaf".to_string() } else { format!("Node{}", index + 1) };
            definitions.insert(
                format!("Node{index}"),
                json!({
                    "properties": {
                        "Left": { "$ref": format!("#/definitions/{target}") },
                        "Right": { "$ref": format!("#/definitions/{target}") }
                    }
                }),
            );
        }
        let schema = json!({
            "definitions": definitions,
            "allOf": [{
                "if": { "required": ["Mode"] },
                "then": { "properties": { "Value": { "$ref": "#/definitions/Node0" } } }
            }]
        });

        let findings = unsupported_root_conditionals("AWS::Test::T", &schema);
        assert!(findings.iter().any(|finding| finding.contains("exceeds conditional reference depth")), "{findings:?}");
        assert!(findings.len() <= MAX_CONDITIONAL_REFERENCE_DEPTH + 2, "audit expanded shared graph: {findings:?}");
    }

    #[test]
    fn ordinary_composition_preserves_boolean_schema_branches() {
        let schema = json!({
            "definitions": { "Disabled": false },
            "properties": { "Direct": false },
            "allOf": [false],
            "anyOf": [true, false],
            "oneOf": [false, { "required": ["Nested"] }]
        });

        let compiled = compile_schema("AWS::Test::T", &schema);

        assert_eq!(compiled.definitions["Disabled"].boolean_schema, Some(false));
        assert_eq!(compiled.properties["Direct"].boolean_schema, Some(false));
        assert_eq!(compiled.all_of[0].boolean_schema, Some(false));
        assert_eq!(compiled.any_of[0].boolean_schema, Some(true));
        assert_eq!(compiled.any_of[1].boolean_schema, Some(false));
        assert_eq!(compiled.one_of[0].boolean_schema, Some(false));
    }

    #[test]
    fn conditional_audit_accepts_supported_predicates_in_every_schema_container() {
        let schema = json!({
            "if": { "required": ["Root"] },
            "then": {},
            "properties": {
                "Config": {
                    "if": { "contains": { "const": "x" } },
                    "then": {}
                },
                "Items": {
                    "type": "array",
                    "items": {
                        "if": { "maximum": 4 },
                        "then": {}
                    }
                }
            },
            "definitions": {
                "Nested": {
                    "if": { "minimum": 1 },
                    "then": {}
                }
            },
            "allOf": [{
                "anyOf": [{
                    "if": { "exclusiveMinimum": 0 },
                    "then": {}
                }]
            }]
        });
        let findings = unsupported_root_conditionals("AWS::Test::T", &schema);

        assert!(findings.is_empty(), "represented nested predicates must pass preflight: {findings:?}");
    }

    #[test]
    fn conditional_branch_audit_accepts_format_and_object_bounds() {
        let schema = json!({
            "allOf": [{
                "if": { "required": ["Mode"] },
                "then": {
                    "properties": {
                        "Formatted": { "format": "uri" },
                        "Map": { "minProperties": 1 },
                        "OtherMap": { "maxProperties": 2 }
                    }
                }
            }]
        });
        let findings = unsupported_root_conditionals("AWS::Test::T", &schema);

        assert!(findings.is_empty(), "represented conditional constraints must pass preflight: {findings:?}");
    }

    #[test]
    fn conditional_branch_audit_accepts_every_projectable_keyword() {
        let schema = json!({
            "allOf": [{
                "if": { "required": ["Mode"] },
                "then": {
                    "type": "object",
                    "properties": { "Name": { "type": "string" } },
                    "patternProperties": { "^x": { "type": "integer" } },
                    "items": { "type": "string" },
                    "allOf": [{ "required": ["Name"] }],
                    "anyOf": [{ "const": "a" }],
                    "oneOf": [{ "enum": ["a"] }],
                    "if": { "required": ["Name"] },
                    "else": { "requiredOr": ["A", "B"] },
                    "required": ["Name"],
                    "requiredOr": ["A", "B"],
                    "requiredXor": ["C", "D"],
                    "dependentRequired": { "A": ["B"] },
                    "dependentExcluded": { "C": ["D"] },
                    "dependencies": { "E": ["F"] },
                    "enum": ["a"],
                    "enumCaseInsensitive": ["b"],
                    "not": { "const": "excluded" },
                    "minimum": 1,
                    "maximum": 2,
                    "exclusiveMinimum": 0,
                    "exclusiveMaximum": 3,
                    "multipleOf": 0.5,
                    "minLength": 1,
                    "maxLength": 2,
                    "minItems": 1,
                    "maxItems": 2,
                    "additionalProperties": false,
                    "uniqueItems": true,
                    "pattern": "^value$",
                    "const": "fixed"
                }
            }]
        });

        assert!(unsupported_root_conditionals("AWS::Test::T", &schema).is_empty());
    }

    #[test]
    fn conditional_branch_audit_rejects_unrepresented_shapes() {
        let schema = json!({
            "allOf": [{
                "if": { "required": ["Mode"] },
                "then": {
                    "properties": { "Disabled": false },
                    "items": [{ "type": "string" }],
                    "dependencies": { "Config": { "required": ["Other"] } },
                    "not": { "pattern": "^excluded$" },
                    "contains": { "const": "item" }
                }
            }]
        });
        let findings = unsupported_root_conditionals("AWS::Test::T", &schema);

        assert!(
            findings.iter().any(|finding| finding.contains("items uses unsupported tuple validation")),
            "tuple-form items must fail preflight: {findings:?}"
        );
        for represented in ["dependencies", "not", "contains"] {
            assert!(
                findings.iter().all(|finding| !finding.contains(represented)),
                "represented keyword '{represented}' must pass preflight: {findings:?}"
            );
        }
    }

    #[test]
    fn conditional_audit_resolves_local_references_in_their_usage_context() {
        let schema = json!({
            "definitions": {
                "BranchConstraint": { "format": "uri", "minProperties": 1 },
                "PredicateConstraint": { "futureSelector": "strict" },
                "CycleA": { "$ref": "#/definitions/CycleB" },
                "CycleB": { "$ref": "#/definitions/CycleA" }
            },
            "allOf": [{
                "if": {
                    "properties": {
                        "Mode": { "$ref": "#/definitions/PredicateConstraint" }
                    }
                },
                "then": {
                    "properties": {
                        "Config": { "$ref": "#/definitions/BranchConstraint" },
                        "Cycle": { "$ref": "#/definitions/CycleA" }
                    }
                }
            }]
        });
        let findings = unsupported_root_conditionals("AWS::Test::T", &schema);

        for expected in ["PredicateConstraint", "futureSelector"] {
            assert!(findings.iter().any(|finding| finding.contains(expected)), "missing {expected}: {findings:?}");
        }
        assert!(
            findings.iter().all(|finding| !finding.contains("BranchConstraint")),
            "represented referenced branch constraints must pass preflight: {findings:?}"
        );
    }

    #[test]
    fn conditional_audit_rejects_only_uncompiled_schema_valued_containers() {
        let schema = json!({
            "properties": {
                "Additional": {
                    "additionalProperties": { "if": { "required": ["Mode"] }, "then": {} }
                },
                "Negated": {
                    "not": { "if": { "required": ["Mode"] }, "then": {} }
                },
                "Dependent": {
                    "dependencies": {
                        "Mode": { "if": { "required": ["Other"] }, "then": {} }
                    }
                }
            }
        });
        let findings = unsupported_root_conditionals("AWS::Test::T", &schema);

        assert!(
            findings.iter().any(|finding| finding.contains("additionalProperties contains")),
            "schema-valued additionalProperties must fail preflight: {findings:?}"
        );
        assert!(
            findings.iter().all(|finding| !finding.contains(".not contains") && !finding.contains("dependencies.Mode")),
            "compiled schema-valued containers must pass preflight: {findings:?}"
        );
    }

    #[test]
    fn conditional_audit_rejects_empty_condition_collections() {
        for (keyword, value) in [("type", json!([])), ("anyOf", json!([])), ("oneOf", json!([])), ("allOf", json!([]))]
        {
            let schema = json!({
                "allOf": [{ "if": { (keyword): value }, "then": { "required": ["Value"] } }]
            });
            let findings = unsupported_root_conditionals("AWS::Test::T", &schema);
            assert!(!findings.is_empty(), "{keyword} must not compile silently: {findings:?}");
        }
    }

    #[test]
    fn conditional_audit_rejects_malformed_values_and_nested_unknown_keywords() {
        let schema = json!({
            "allOf": [{
                "if": {
                    "required": "Mode",
                    "properties": { "Mode": { "futureSelector": "strict" } }
                },
                "then": {
                    "properties": {
                        "Limit": { "maximum": "1" },
                        "Multiple": { "multipleOf": 0 },
                        "Excluded": { "not": { "enum": "bad" } }
                    },
                    "additionalProperties": { "type": "string" },
                    "allOf": [42]
                },
                "else": 42
            }]
        });
        let findings = unsupported_root_conditionals("AWS::Test::T", &schema);

        for expected in [
            "if.required must be an array of unique strings",
            "properties.Mode",
            "futureSelector",
            "properties.Limit.maximum must be a number",
            "properties.Multiple.multipleOf must be a positive number",
            "properties.Excluded.not.enum must be a non-empty array of unique values",
            "additionalProperties uses a schema",
            "allOf must contain only schema objects or booleans",
            "else must be a schema object or boolean",
        ] {
            assert!(findings.iter().any(|finding| finding.contains(expected)), "missing {expected}: {findings:?}");
        }
    }

    #[test]
    fn conditional_audit_accepts_boolean_schemas() {
        for branch_value in [true, false] {
            let schema = json!({
                "allOf": [{
                    "if": { "required": ["Mode"] },
                    "then": {
                        "properties": { "Value": branch_value },
                        "items": branch_value,
                        "allOf": [branch_value]
                    }
                }]
            });

            assert!(
                unsupported_root_conditionals("AWS::Test::Boolean", &schema).is_empty(),
                "boolean schema {branch_value} must be represented"
            );
        }
    }

    #[test]
    fn numeric_constraints_compile_into_option_f64_fields() {
        let compiled = compile_schema(
            "AWS::Test::T",
            &json!({
                "properties": {
                    "P": {
                        "type": "number",
                        "minimum": 1.5,
                        "maximum": 99.9,
                        "exclusiveMinimum": 0.1,
                        "exclusiveMaximum": 100.0
                    }
                }
            }),
        );
        let p = &compiled.properties["P"];
        assert_eq!(p.minimum, Some(1.5));
        assert_eq!(p.maximum, Some(99.9));
        assert_eq!(p.exclusive_minimum, Some(0.1));
        assert_eq!(p.exclusive_maximum, Some(100.0));
    }

    #[test]
    fn u64_constraints_compile_into_option_u64_fields() {
        let compiled = compile_schema(
            "AWS::Test::T",
            &json!({
                "properties": {
                    "P": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 256
                    },
                    "A": {
                        "type": "array",
                        "minItems": 0,
                        "maxItems": 10
                    },
                    "O": {
                        "type": "object",
                        "minProperties": 1,
                        "maxProperties": 5
                    }
                }
            }),
        );
        assert_eq!(compiled.properties["P"].min_length, Some(1));
        assert_eq!(compiled.properties["P"].max_length, Some(256));
        assert_eq!(compiled.properties["A"].min_items, Some(0));
        assert_eq!(compiled.properties["A"].max_items, Some(10));
        assert_eq!(compiled.properties["O"].min_properties, Some(1));
        assert_eq!(compiled.properties["O"].max_properties, Some(5));
    }

    #[test]
    fn string_constraints_compile_into_option_string_fields() {
        let compiled = compile_schema(
            "AWS::Test::T",
            &json!({
                "description": "resource documentation",
                "properties": {
                    "P": { "type": "string", "pattern": "^x$", "format": "uri", "description": "desc" }
                },
                "replacementStrategy": "delete_then_create",
                "documentationUrl": "https://docs",
                "sourceUrl": "https://src"
            }),
        );
        let p = &compiled.properties["P"];
        assert_eq!(p.pattern.as_deref(), Some("^x$"));
        assert_eq!(p.format.as_deref(), Some("uri"));
        assert_eq!(compiled.replacement_strategy.as_deref(), Some("delete_then_create"));
        assert_eq!(compiled.documentation_url.as_deref(), Some("https://docs"));
        assert_eq!(compiled.source_url.as_deref(), Some("https://src"));
        // `description` is an annotation: it is neither compiled nor serialized,
        // so the bundled artifact does not carry documentation prose.
        let serialized = serde_json::to_string(&compiled).expect("compiled schema serializes");
        assert!(!serialized.contains("description"), "description must not reach the compiled schema: {serialized}");
    }

    #[test]
    fn metadata_pointer_arrays_all_strip_properties_prefix() {
        // Confirm every keyword in METADATA_POINTER_ARRAYS is handled by
        // compile_schema and produces stripped dot-notation paths.
        let compiled = compile_schema(
            "AWS::Test::T",
            &json!({
                "readOnlyProperties": ["/properties/A"],
                "writeOnlyProperties": ["/properties/B"],
                "createOnlyProperties": ["/properties/C"],
                "deprecatedProperties": ["/properties/D"],
                "conditionalCreateOnlyProperties": ["/properties/E"],
                "primaryIdentifier": ["/properties/F"]
            }),
        );
        assert_eq!(compiled.read_only_properties, vec!["A"]);
        assert_eq!(compiled.write_only_properties, vec!["B"]);
        assert_eq!(compiled.create_only_properties, vec!["C"]);
        assert_eq!(compiled.deprecated_properties, vec!["D"]);
        assert_eq!(compiled.conditional_create_only_properties, vec!["E"]);
        assert_eq!(compiled.primary_identifier, vec!["F"]);
    }

    #[test]
    fn definitions_ref_prefix_is_used_in_compile_prop() {
        let compiled = compile_schema(
            "AWS::Test::T",
            &json!({
                "properties": { "P": { "$ref": "#/definitions/D" } },
                "definitions": { "D": { "type": "object" } }
            }),
        );
        assert_eq!(compiled.properties["P"].ref_name.as_deref(), Some("D"));
    }

    #[test]
    fn schema_maps_slice_matches_recursive_compilation() {
        // All three SCHEMA_MAPS keywords produce keyed maps when present.
        let compiled = compile_schema(
            "AWS::Test::T",
            &json!({
                "properties": { "P": { "type": "string" } },
                "definitions": { "D": { "type": "object" } }
            }),
        );
        assert!(compiled.properties.contains_key("P"));
        assert!(compiled.definitions.contains_key("D"));
        // patternProperties are compiled at the property level, not root.
        let compiled_prop = compile_schema(
            "AWS::Test::T",
            &json!({
                "properties": {
                    "Map": { "type": "object", "patternProperties": { "^k$": { "type": "string" } } }
                }
            }),
        );
        assert!(compiled_prop.properties["Map"].pattern_properties.contains_key("^k$"));
    }

    #[test]
    fn ref_siblings_enforce_keeps_constraints_beside_a_ref() {
        let compiled = compile_schema_with(
            "AWS::Test::T",
            &json!({
                "properties": { "P": { "$ref": "#/definitions/D", "maxLength": 3, "pattern": "^a" } },
                "definitions": { "D": { "type": "string" } }
            }),
            RefSiblings::Enforce,
        );
        let prop = &compiled.properties["P"];
        assert_eq!(prop.ref_name.as_deref(), Some("D"));
        assert_eq!(prop.max_length, Some(3), "Enforce must keep constraint siblings");
        assert_eq!(prop.pattern.as_deref(), Some("^a"));
    }

    #[test]
    fn ref_siblings_ignore_drops_everything_beside_a_ref() {
        // Draft-07 - the dialect the CloudFormation registry validates with -
        // ignores keywords beside a `$ref`. The build pipeline compiles bundled
        // schemas this way so the engine never enforces more than
        // CloudFormation's own contract.
        let compiled = compile_schema_with(
            "AWS::Test::T",
            &json!({
                "properties": {
                    "P": { "$ref": "#/definitions/D", "maxLength": 3, "pattern": "^a" },
                    "Q": { "$ref": "not-a-definitions-ref", "maxLength": 3 }
                },
                "definitions": { "D": { "type": "string" } }
            }),
            RefSiblings::Ignore,
        );
        let prop = &compiled.properties["P"];
        assert_eq!(prop.ref_name.as_deref(), Some("D"));
        assert_eq!(prop.max_length, None, "Ignore must drop constraint siblings");
        assert_eq!(prop.pattern, None);
        let unresolvable = &compiled.properties["Q"];
        assert_eq!(unresolvable.ref_name, None);
        assert_eq!(
            unresolvable.max_length, None,
            "a $ref outside definitions compiles to an unconstrained property under Ignore, matching the \
             historical bundled artifact"
        );
    }

    #[test]
    fn condition_schema_type_is_compiled() {
        let cond = compile_condition_schema(&json!({ "type": "object", "required": ["A"] }), RefSiblings::Enforce);
        match cond.prop_type.as_ref().expect("the condition's type must be compiled") {
            PropType::Single(name) => assert_eq!(name, "object"),
            PropType::Multi(names) => panic!("expected a single type, got {names:?}"),
        }
    }
}

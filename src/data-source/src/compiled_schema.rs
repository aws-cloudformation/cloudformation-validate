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
use std::collections::BTreeMap;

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

    /// Keywords whose value is a JSON array of property-name strings, validated
    /// as `Vec<String>`.
    pub const STRING_ARRAY_CONSTRAINTS: &[&str] = &[REQUIRED, REQUIRED_OR, REQUIRED_XOR];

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
    pub const CONST: &str = "const";
    pub const ITEMS: &str = "items";
    pub const TYPE_NAME: &str = "typeName";

    // ─── Unrepresented validation keywords ──────────────────────────────────
    //
    // JSON Schema validation keywords that exist in the spec but have no field
    // in the compiled schema model, so nothing enforces them. An overlay
    // stating any of these would silently weaken the author's intent.

    pub const UNREPRESENTED_VALIDATION_KEYWORDS: &[&str] =
        &["propertyNames", "contains", "minContains", "maxContains", "additionalItems", "unevaluatedProperties"];

    // ─── multipleOf keyword ─────────────────────────────────────────────────

    pub const MULTIPLE_OF: &str = "multipleOf";

    // ─── dependencies keyword ───────────────────────────────────────────────
    //
    // Draft-07 `dependencies` can be array-form (unioned into
    // `dependentRequired`) or schema-form (not represented).

    pub const DEPENDENCIES: &str = "dependencies";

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

    /// The fields a composition branch or a selected conditional `then`/`else`
    /// branch may state. Branches compile to full property schemas, so every
    /// field here is represented and evaluated; a gate admitting only these
    /// fields cannot accept a constraint that would silently go unenforced. The
    /// runtime overlay preflight and the build-time extension ownership gate
    /// admit exactly this set.
    pub const EVALUATED_BRANCH_FIELDS: &[&str] = &[
        REF,
        TYPE,
        ENUM,
        ENUM_CASE_INSENSITIVE,
        NOT,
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
        UNIQUE_ITEMS,
        MIN_PROPERTIES,
        MAX_PROPERTIES,
        REQUIRED,
        PROPERTIES,
        ADDITIONAL_PROPERTIES,
        PATTERN_PROPERTIES,
        ITEMS,
        ALL_OF,
        ANY_OF,
        ONE_OF,
        DEPENDENT_REQUIRED,
        DEPENDENT_EXCLUDED,
        REQUIRED_OR,
        REQUIRED_XOR,
        IF,
        THEN,
        ELSE,
        DEPENDENCIES,
    ];

    /// The fields the conditional matcher evaluates for a property named by an
    /// `if` schema: value constraints (`enum`/`not`/`const`/`pattern`/`type`),
    /// nested `required`, and the length/count bounds, each scoped to its
    /// instance type per draft-07. A field outside this set would be ignored
    /// while matching, so the condition would hold more often than it states.
    pub const EVALUATED_CONDITION_PROPERTY_FIELDS: &[&str] = &[
        REF,
        TYPE,
        ENUM,
        NOT,
        CONST,
        PATTERN,
        REQUIRED,
        MIN_ITEMS,
        MAX_ITEMS,
        MIN_LENGTH,
        MAX_LENGTH,
        MIN_PROPERTIES,
        MAX_PROPERTIES,
    ];

    /// The JSON and CloudFormation property type names schema validation
    /// enforces.
    pub const PROPERTY_TYPE_NAMES: &[&str] =
        &["string", "integer", "number", "double", "float", "boolean", "array", "object", "null"];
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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_or: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_xor: Vec<String>,
}

#[derive(Serialize, Deserialize, Default)]
pub struct IfThenElse {
    pub condition: ConditionSchema,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub then_schema: Option<SubSchema>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub else_schema: Option<SubSchema>,
}

#[derive(Serialize, Deserialize, Default)]
pub struct ConditionSchema {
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
    pub ref_name: Option<String>,
    #[serde(default, rename = "type", skip_serializing_if = "Option::is_none")]
    pub prop_type: Option<PropType>,
    #[serde(default, rename = "enum", skip_serializing_if = "Vec::is_empty")]
    pub enum_values: Vec<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub enum_case_insensitive: Vec<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_enum: Vec<serde_json::Value>,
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
    let mut props = BTreeMap::new();
    if let Some(p) = raw.get(keywords::PROPERTIES).and_then(|v| v.as_object()) {
        for (k, v) in p {
            props.insert(k.clone(), compile_prop_with(v, ref_siblings));
        }
    }

    let mut all_of = Vec::new();
    let mut if_then_else = Vec::new();
    if let Some(arr) = raw.get(keywords::ALL_OF).and_then(|v| v.as_array()) {
        for item in arr {
            if item.get(keywords::IF).is_some() {
                if let Some(ite) = compile_if_then_else(item, ref_siblings) {
                    if_then_else.push(ite);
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
        condition: compile_condition_schema(negated_schema, ref_siblings),
        then_schema: Some(SubSchema { dependent_excluded, ..Default::default() }),
        else_schema: None,
    })
}

fn compile_if_then_else(raw: &serde_json::Value, ref_siblings: RefSiblings) -> Option<IfThenElse> {
    let if_val = raw.get(keywords::IF)?;
    let condition = compile_condition_schema(if_val, ref_siblings);
    let then_schema = raw.get(keywords::THEN).map(|branch| compile_sub(branch, ref_siblings));
    let else_schema = raw.get(keywords::ELSE).map(|branch| compile_sub(branch, ref_siblings));
    if then_schema.is_none() && else_schema.is_none() {
        return None;
    }
    Some(IfThenElse { condition, then_schema, else_schema })
}

/// Compile the JSON Schema predicate used by a conditional extension.
///
/// Callers choose how `$ref` siblings are handled because bundled schemas use
/// draft-07 semantics while caller-provided overlays enforce their siblings.
pub fn compile_condition_schema(raw: &serde_json::Value, ref_siblings: RefSiblings) -> ConditionSchema {
    let obj = match raw.as_object() {
        Some(o) => o,
        None => return ConditionSchema::default(),
    };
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
    ConditionSchema {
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

/// Describes every resource-root conditional whose `if` schema the compiler
/// cannot represent faithfully: a keyword outside
/// [`keywords::COMPILE_CONDITION_SCHEMA_FIELDS`], or an `if` that states no
/// condition at all. Such a condition would compile to one that always (or
/// never) matches, silently changing what the `then` branch applies to, so the
/// build pipeline refuses to emit it. Sub-conditions under `allOf`, `anyOf`,
/// `oneOf`, and `not` follow the same grammar and are audited recursively.
pub fn unsupported_root_conditionals(type_name: &str, raw: &serde_json::Value) -> Vec<String> {
    let Some(all_of) = raw.get(keywords::ALL_OF).and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    let mut findings = Vec::new();
    for (index, entry) in all_of.iter().enumerate() {
        if let Some(condition) = entry.get(keywords::IF) {
            audit_condition(condition, &format!("{type_name} allOf[{index}].if"), &mut findings);
        }
    }
    findings
}

fn audit_condition(condition: &serde_json::Value, location: &str, findings: &mut Vec<String>) {
    let Some(members) = condition.as_object() else {
        findings.push(format!("{location} must be a JSON object"));
        return;
    };
    let unsupported: Vec<&str> = members
        .keys()
        .map(String::as_str)
        .filter(|key| {
            !keywords::COMPILE_CONDITION_SCHEMA_FIELDS.contains(key) && !keywords::REF_ANNOTATION_KEYWORDS.contains(key)
        })
        .collect();
    if !unsupported.is_empty() {
        findings.push(format!("{location} uses keywords the condition compiler does not represent: {unsupported:?}"));
    }
    let states_a_condition =
        members.keys().any(|key| keywords::COMPILE_CONDITION_SCHEMA_FIELDS.contains(&key.as_str()));
    if !states_a_condition {
        findings.push(format!("{location} states no condition"));
    }
    for keyword in [keywords::ALL_OF, keywords::ANY_OF, keywords::ONE_OF] {
        if let Some(sub_conditions) = members.get(keyword).and_then(|v| v.as_array()) {
            for (index, sub_condition) in sub_conditions.iter().enumerate() {
                audit_condition(sub_condition, &format!("{location}.{keyword}[{index}]"), findings);
            }
        }
    }
    if let Some(negated) = members.get(keywords::NOT) {
        audit_condition(negated, &format!("{location}.not"), findings);
    }
}

/// The location label every [`unrepresentable_fragment_constructs`] finding is
/// relative to.
const FRAGMENT_ROOT_LOCATION: &str = "fragment";

/// Describes every construct in a standalone schema fragment that the compiled
/// model cannot represent faithfully.
///
/// A fragment validates the value found at a template location instead of
/// being merged into a resource provider schema, and it compiles the way a
/// property schema does. The compiler drops or misreads some constructs: a
/// keyword with no compiled field, a `$ref` (a fragment has no definitions to
/// resolve it against), a `false` schema, a schema-valued
/// `additionalProperties`, a keyword beside a conditional inside `allOf`, or a
/// condition the conditional matcher would only partly evaluate. Each of those
/// would let the compiled fragment accept a value the fragment rejects, so each
/// is reported instead. An empty result means compilation loses no constraint.
pub fn unrepresentable_fragment_constructs(fragment: &serde_json::Value) -> Vec<String> {
    let mut findings = Vec::new();
    audit_fragment_schema(fragment, FRAGMENT_ROOT_LOCATION, &mut findings);
    findings
}

fn audit_fragment_schema(schema: &serde_json::Value, location: &str, findings: &mut Vec<String>) {
    let members = match schema {
        serde_json::Value::Object(members) => members,
        serde_json::Value::Bool(true) => return,
        serde_json::Value::Bool(false) => {
            findings.push(format!("{location} is a `false` schema, which has no compiled representation"));
            return;
        }
        _ => {
            findings.push(format!("{location} must be a schema object"));
            return;
        }
    };
    for (keyword, value) in members {
        let keyword_location = format!("{location}.{keyword}");
        match keyword.as_str() {
            annotation if keywords::REF_ANNOTATION_KEYWORDS.contains(&annotation) => {}
            keywords::REF => findings.push(unresolvable_ref_finding(&keyword_location)),
            keywords::PROPERTIES | keywords::PATTERN_PROPERTIES => {
                audit_fragment_schema_map(value, &keyword_location, findings);
            }
            keywords::ITEMS | keywords::THEN | keywords::ELSE => {
                audit_fragment_schema(value, &keyword_location, findings)
            }
            keywords::ALL_OF => audit_fragment_all_of(value, &keyword_location, findings),
            keywords::ANY_OF | keywords::ONE_OF => audit_fragment_branches(value, &keyword_location, findings),
            keywords::IF => audit_fragment_condition(value, &keyword_location, findings),
            keywords::NOT => audit_negated_values(value, &keyword_location, findings),
            keywords::TYPE => audit_type_names(value, &keyword_location, findings),
            keywords::DEPENDENCIES => audit_property_dependencies(value, &keyword_location, findings),
            evaluated if keywords::EVALUATED_BRANCH_FIELDS.contains(&evaluated) => {
                if let Some(problem) = keyword_value_problem(evaluated, value) {
                    findings.push(format!("{keyword_location} {problem}"));
                }
            }
            _ => findings.push(format!("{keyword_location} has no representation in the compiled schema model")),
        }
    }
}

fn audit_fragment_schema_map(schemas: &serde_json::Value, location: &str, findings: &mut Vec<String>) {
    let Some(schemas) = schemas.as_object() else {
        findings.push(format!("{location} must map names to schemas"));
        return;
    };
    for (name, schema) in schemas {
        audit_fragment_schema(schema, &format!("{location}.{name}"), findings);
    }
}

fn audit_fragment_branches(branches: &serde_json::Value, location: &str, findings: &mut Vec<String>) {
    let Some(branches) = branches.as_array() else {
        findings.push(format!("{location} must be an array of schemas"));
        return;
    };
    for (index, branch) in branches.iter().enumerate() {
        audit_fragment_schema(branch, &format!("{location}[{index}]"), findings);
    }
}

/// `allOf` entries holding an `if` compile into conditionals that keep only
/// the `if`/`then`/`else` members, so anything else stated beside them would
/// be dropped.
fn audit_fragment_all_of(entries: &serde_json::Value, location: &str, findings: &mut Vec<String>) {
    audit_fragment_branches(entries, location, findings);
    for (index, entry) in entries.as_array().into_iter().flatten().enumerate() {
        let Some(members) = entry.as_object().filter(|members| members.contains_key(keywords::IF)) else {
            continue;
        };
        let dropped: Vec<&str> = members
            .keys()
            .map(String::as_str)
            .filter(|key| !keywords::CONDITIONALS.contains(key) && !keywords::REF_ANNOTATION_KEYWORDS.contains(key))
            .collect();
        if !dropped.is_empty() {
            findings.push(format!("{location}[{index}] states {dropped:?} beside a conditional, which compiles away"));
        }
    }
}

fn audit_fragment_condition(condition: &serde_json::Value, location: &str, findings: &mut Vec<String>) {
    audit_condition(condition, location, findings);
    audit_condition_members(condition, location, findings);
}

/// The checks [`audit_condition`] leaves out because the root-conditional gate
/// predates them: what each condition property states, and the condition-level
/// `type`, which the matcher evaluates against an object and therefore can only
/// satisfy when it names `object`.
fn audit_condition_members(condition: &serde_json::Value, location: &str, findings: &mut Vec<String>) {
    let Some(members) = condition.as_object() else {
        return;
    };
    if let Some(type_value) = members.get(keywords::TYPE) {
        let type_location = format!("{location}.{}", keywords::TYPE);
        audit_type_names(type_value, &type_location, findings);
        if !type_names(type_value).contains(&"object") {
            findings.push(format!("{type_location} never matches: the conditional matcher only evaluates objects"));
        }
    }
    if let Some(required) = members.get(keywords::REQUIRED)
        && let Some(problem) = keyword_value_problem(keywords::REQUIRED, required)
    {
        findings.push(format!("{location}.{} {problem}", keywords::REQUIRED));
    }
    if let Some(properties) = members.get(keywords::PROPERTIES) {
        let properties_location = format!("{location}.{}", keywords::PROPERTIES);
        match properties.as_object() {
            Some(properties) => {
                for (name, property) in properties {
                    audit_condition_property(property, &format!("{properties_location}.{name}"), findings);
                }
            }
            None => findings.push(format!("{properties_location} must map property names to schemas")),
        }
    }
    for keyword in [keywords::ALL_OF, keywords::ANY_OF, keywords::ONE_OF] {
        let Some(sub_conditions) = members.get(keyword) else {
            continue;
        };
        let Some(sub_conditions) = sub_conditions.as_array() else {
            findings.push(format!("{location}.{keyword} must be an array of conditions"));
            continue;
        };
        for (index, sub_condition) in sub_conditions.iter().enumerate() {
            audit_condition_members(sub_condition, &format!("{location}.{keyword}[{index}]"), findings);
        }
    }
    if let Some(negated) = members.get(keywords::NOT) {
        audit_condition_members(negated, &format!("{location}.{}", keywords::NOT), findings);
    }
}

/// A condition property is either a boolean schema (`false` requires the
/// property to be absent, `true` constrains nothing) or a schema object stating
/// only fields the conditional matcher evaluates.
fn audit_condition_property(property: &serde_json::Value, location: &str, findings: &mut Vec<String>) {
    let members = match property {
        serde_json::Value::Bool(_) => return,
        serde_json::Value::Object(members) => members,
        _ => {
            findings.push(format!("{location} must be a schema object"));
            return;
        }
    };
    for (keyword, value) in members {
        let keyword_location = format!("{location}.{keyword}");
        match keyword.as_str() {
            annotation if keywords::REF_ANNOTATION_KEYWORDS.contains(&annotation) => {}
            keywords::REF => findings.push(unresolvable_ref_finding(&keyword_location)),
            keywords::NOT => audit_negated_values(value, &keyword_location, findings),
            keywords::TYPE => audit_type_names(value, &keyword_location, findings),
            evaluated if keywords::EVALUATED_CONDITION_PROPERTY_FIELDS.contains(&evaluated) => {
                if let Some(problem) = keyword_value_problem(evaluated, value) {
                    findings.push(format!("{keyword_location} {problem}"));
                }
            }
            _ => findings.push(format!("{keyword_location} is not evaluated by the conditional matcher")),
        }
    }
}

fn unresolvable_ref_finding(location: &str) -> String {
    format!("{location} cannot be resolved: a fragment carries no definitions of its own")
}

/// `not` compiles only into a list of excluded values, taken from exactly one
/// of its `enum` or `const`.
fn audit_negated_values(negated: &serde_json::Value, location: &str, findings: &mut Vec<String>) {
    let Some(members) = negated.as_object() else {
        findings.push(format!("{location} must be a schema object stating 'enum' or 'const'"));
        return;
    };
    let stated: Vec<&str> =
        members.keys().map(String::as_str).filter(|key| !keywords::REF_ANNOTATION_KEYWORDS.contains(key)).collect();
    match stated.as_slice() {
        [keywords::CONST] => {}
        [keywords::ENUM] => {
            if let Some(problem) =
                members.get(keywords::ENUM).and_then(|values| keyword_value_problem(keywords::ENUM, values))
            {
                findings.push(format!("{location}.{} {problem}", keywords::ENUM));
            }
        }
        _ => findings
            .push(format!("{location} states {stated:?}; only a single 'enum' or 'const' of excluded values compiles")),
    }
}

fn type_names(type_value: &serde_json::Value) -> Vec<&str> {
    match type_value {
        serde_json::Value::String(name) => vec![name.as_str()],
        serde_json::Value::Array(names) => names.iter().filter_map(serde_json::Value::as_str).collect(),
        _ => Vec::new(),
    }
}

fn audit_type_names(type_value: &serde_json::Value, location: &str, findings: &mut Vec<String>) {
    let is_name_list = match type_value {
        serde_json::Value::String(_) => true,
        serde_json::Value::Array(names) => !names.is_empty() && names.iter().all(serde_json::Value::is_string),
        _ => false,
    };
    if !is_name_list {
        findings.push(format!("{location} must be a type name or a non-empty array of type names"));
        return;
    }
    let unknown: Vec<&str> =
        type_names(type_value).into_iter().filter(|name| !keywords::PROPERTY_TYPE_NAMES.contains(name)).collect();
    if !unknown.is_empty() {
        findings.push(format!("{location} names types schema validation does not enforce: {unknown:?}"));
    }
}

/// Draft-07 `dependencies` compiles only in its array form; a schema-valued
/// dependency has no compiled field.
fn audit_property_dependencies(dependencies: &serde_json::Value, location: &str, findings: &mut Vec<String>) {
    let Some(dependencies) = dependencies.as_object() else {
        findings.push(format!("{location} must map property names to arrays of property names"));
        return;
    };
    for (trigger, dependents) in dependencies {
        if !is_string_array(dependents) {
            findings.push(format!(
                "{location}.{trigger} must be an array of property names; schema-form dependencies do not compile"
            ));
        }
    }
}

fn is_string_array(value: &serde_json::Value) -> bool {
    value.as_array().is_some_and(|items| items.iter().all(serde_json::Value::is_string))
}

/// Why a represented keyword's value would compile to something weaker than it
/// states - the compiler skips a value of the wrong JSON type - or `None` when
/// the value compiles as written.
fn keyword_value_problem(keyword: &str, value: &serde_json::Value) -> Option<&'static str> {
    if keywords::STRING_ARRAY_CONSTRAINTS.contains(&keyword) {
        return (!is_string_array(value)).then_some("must be an array of property names");
    }
    if keywords::ENUM_KEYWORDS.contains(&keyword) {
        return value.as_array().is_none_or(|values| values.is_empty()).then_some("must be a non-empty array");
    }
    if keywords::DEPENDENCY_MAPS.contains(&keyword) {
        return (!value.as_object().is_some_and(|dependencies| dependencies.values().all(is_string_array)))
            .then_some("must map property names to arrays of property names");
    }
    if keywords::NUMERIC_CONSTRAINTS.contains(&keyword) {
        return (!value.is_number()).then_some("must be a number");
    }
    if keyword == keywords::MULTIPLE_OF {
        return (!value.as_f64().is_some_and(|divisor| divisor > 0.0)).then_some("must be a positive number");
    }
    if keywords::U64_CONSTRAINTS.contains(&keyword) {
        return value.as_u64().is_none().then_some("must be a non-negative integer");
    }
    if keyword == keywords::ADDITIONAL_PROPERTIES {
        return (!value.is_boolean())
            .then_some("must be a boolean; a schema-valued form has no compiled representation");
    }
    if keywords::BOOL_CONSTRAINTS.contains(&keyword) {
        return (!value.is_boolean()).then_some("must be a boolean");
    }
    if keywords::STRING_CONSTRAINTS.contains(&keyword) {
        return (!value.is_string()).then_some("must be a string");
    }
    None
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

fn compile_prop_with(raw: &serde_json::Value, ref_siblings: RefSiblings) -> PropSchema {
    let obj = match raw.as_object() {
        Some(o) => o,
        None => return PropSchema::default(),
    };
    // When a $ref is present, compile it as the ref_name. Under
    // [`RefSiblings::Enforce`], represented sibling constraints beside the
    // reference are additionally compiled and merged at validation time via
    // `PropSchema::resolve`. Under [`RefSiblings::Ignore`] - draft-07
    // evaluation, used for bundled schemas - everything beside the reference is
    // dropped. Annotations beside a $ref are ignored either way.
    let raw_ref = obj.get(keywords::REF).and_then(|v| v.as_str());
    let ref_name = raw_ref.and_then(|ref_str| ref_str.strip_prefix(keywords::DEFINITIONS_REF_PREFIX).map(String::from));
    if raw_ref.is_some() && ref_siblings == RefSiblings::Ignore {
        return PropSchema { ref_name, ..Default::default() };
    }
    // If the property is $ref-only (no other constraint keywords), return early.
    if ref_name.is_some() {
        let has_constraint_siblings = obj.keys().any(|key| {
            key != keywords::REF
                && !keywords::REF_ANNOTATION_KEYWORDS.contains(&key.as_str())
                && key != keywords::RELATIONSHIP_REF
        });
        if !has_constraint_siblings {
            return PropSchema { ref_name, ..Default::default() };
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
    let items = obj.get(keywords::ITEMS).map(|v| Box::new(compile_prop_with(v, ref_siblings)));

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
            // Schema-form dependencies are not represented; they are handled by
            // the overlay preflight rejection path.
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
        && let Some(ite) = compile_if_then_else(raw, ref_siblings)
    {
        if_then_else.push(ite);
    }

    // Compile allOf, splitting conditionals.
    let mut all_of_branches = Vec::new();
    if let Some(arr) = obj.get(keywords::ALL_OF).and_then(|v| v.as_array()) {
        for item in arr {
            if item.get(keywords::IF).is_some() {
                if let Some(ite) = compile_if_then_else(item, ref_siblings) {
                    if_then_else.push(ite);
                }
            } else {
                all_of_branches.push(compile_sub(item, ref_siblings));
            }
        }
    }

    let not_enum = obj
        .get(keywords::NOT)
        .and_then(|value| value.as_object())
        .map(|negated| {
            negated
                .get(keywords::ENUM)
                .and_then(|value| value.as_array())
                .cloned()
                .or_else(|| negated.get(keywords::CONST).cloned().map(|value| vec![value]))
                .unwrap_or_default()
        })
        .unwrap_or_default();

    PropSchema {
        ref_name,
        prop_type,
        enum_values: obj.get(keywords::ENUM).and_then(|v| v.as_array()).cloned().unwrap_or_default(),
        enum_case_insensitive: obj
            .get(keywords::ENUM_CASE_INSENSITIVE)
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default(),
        not_enum,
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
        required_or: str_arr(obj.get(keywords::REQUIRED_OR).cloned().as_ref()),
        required_xor: str_arr(obj.get(keywords::REQUIRED_XOR).cloned().as_ref()),
    }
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
    fn root_conditional_audit_rejects_unrepresented_keywords_and_empty_conditions() {
        let schema = json!({
            "allOf": [
                { "if": { "minimum": 1 }, "then": {} },
                { "if": { "description": "says nothing" }, "then": {} },
                { "if": { "oneOf": [{ "maximum": 60 }] }, "then": {} }
            ]
        });
        let findings = unsupported_root_conditionals("AWS::Test::T", &schema);
        assert_eq!(findings.len(), 5, "{findings:?}");
        assert!(findings[0].contains("allOf[0].if") && findings[0].contains("\"minimum\""));
        assert!(findings[1].contains("allOf[0].if states no condition"));
        assert!(findings[2].contains("allOf[1].if states no condition"));
        assert!(findings[3].contains("allOf[2].if.oneOf[0]") && findings[3].contains("\"maximum\""));
        assert!(findings[4].contains("allOf[2].if.oneOf[0] states no condition"));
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

    #[test]
    fn fragment_audit_accepts_every_construct_the_compiler_represents() {
        let fragment = json!({
            "description": "Aurora engines need a port and exclude provisioned IOPS",
            "allOf": [
                {
                    "if": {
                        "properties": { "Engine": { "enum": ["aurora-mysql"] }, "Iops": false },
                        "required": ["Engine"]
                    },
                    "then": {
                        "required": ["Port"],
                        "properties": { "Port": { "type": "integer", "minimum": 1, "maximum": 65535 } }
                    },
                    "else": { "dependentExcluded": { "Port": ["Engine"] } }
                },
                { "anyOf": [{ "required": ["DBClusterIdentifier"] }, { "required": ["SourceDBInstanceIdentifier"] }] }
            ],
            "properties": {
                "Tags": {
                    "type": "array",
                    "items": { "type": "object", "required": ["Key"], "properties": { "Key": { "maxLength": 128 } } }
                },
                "StorageType": { "not": { "const": "standard" } },
                "Labels": { "patternProperties": { "^[a-z]+$": { "type": "string" } }, "additionalProperties": false }
            },
            "if": { "not": { "required": ["SnapshotIdentifier"] }, "type": "object" },
            "then": { "properties": { "LicenseModel": { "enumCaseInsensitive": ["license-included"] } } },
            "dependencies": { "MonitoringInterval": ["MonitoringRoleArn"] },
            "requiredXor": ["DBClusterIdentifier", "AllocatedStorage"]
        });

        assert_eq!(unrepresentable_fragment_constructs(&fragment), Vec::<String>::new());
    }

    #[test]
    fn fragment_audit_reports_keywords_without_a_compiled_representation() {
        let fragment = json!({
            "cfnGather": { "gather": {}, "schema": {} },
            "propertyNames": { "not": { "enum": ["AWS_REGION"] } },
            "definitions": { "Name": { "type": "string" } },
            "properties": { "Name": { "$ref": "#/definitions/Name" } },
            "us-east-1": { "enum": ["t3.micro"] }
        });

        assert_eq!(
            unrepresentable_fragment_constructs(&fragment),
            vec![
                "fragment.cfnGather has no representation in the compiled schema model".to_string(),
                "fragment.propertyNames has no representation in the compiled schema model".to_string(),
                "fragment.definitions has no representation in the compiled schema model".to_string(),
                "fragment.properties.Name.$ref cannot be resolved: a fragment carries no definitions of its own"
                    .to_string(),
                "fragment.us-east-1 has no representation in the compiled schema model".to_string(),
            ]
        );
    }

    #[test]
    fn fragment_audit_reports_constructs_the_compiler_drops() {
        let fragment = json!({
            "allOf": [{ "if": { "required": ["Encrypted"] }, "then": { "properties": { "KmsKeyId": false } }, "required": ["Name"] }],
            "additionalProperties": { "type": "string" },
            "items": [{ "type": "string" }],
            "properties": {
                "Ports": { "not": { "required": ["FromPort"] } },
                "Mode": { "not": { "enum": ["legacy"], "const": "old" } }
            }
        });

        assert_eq!(
            unrepresentable_fragment_constructs(&fragment),
            vec![
                "fragment.allOf[0].then.properties.KmsKeyId is a `false` schema, which has no compiled representation"
                    .to_string(),
                r#"fragment.allOf[0] states ["required"] beside a conditional, which compiles away"#.to_string(),
                "fragment.additionalProperties must be a boolean; a schema-valued form has no compiled representation"
                    .to_string(),
                "fragment.items must be a schema object".to_string(),
                r#"fragment.properties.Ports.not states ["required"]; only a single 'enum' or 'const' of excluded values compiles"#
                    .to_string(),
                r#"fragment.properties.Mode.not states ["enum", "const"]; only a single 'enum' or 'const' of excluded values compiles"#
                    .to_string(),
            ]
        );
    }

    #[test]
    fn fragment_audit_reports_conditions_the_matcher_would_only_partly_evaluate() {
        let fragment = json!({
            "if": {
                "type": "string",
                "required": [1],
                "properties": {
                    "Engine": { "enumCaseInsensitive": ["mysql"] },
                    "AllocatedStorage": { "minimum": 20 },
                    "Name": { "$ref": "#/definitions/Name" }
                }
            },
            "then": { "required": ["Port"] }
        });

        assert_eq!(
            unrepresentable_fragment_constructs(&fragment),
            vec![
                "fragment.if.type never matches: the conditional matcher only evaluates objects".to_string(),
                "fragment.if.required must be an array of property names".to_string(),
                "fragment.if.properties.Engine.enumCaseInsensitive is not evaluated by the conditional matcher"
                    .to_string(),
                "fragment.if.properties.AllocatedStorage.minimum is not evaluated by the conditional matcher"
                    .to_string(),
                "fragment.if.properties.Name.$ref cannot be resolved: a fragment carries no definitions of its own"
                    .to_string(),
            ]
        );
    }

    #[test]
    fn fragment_audit_applies_the_root_conditional_grammar_to_fragment_conditions() {
        let fragment = json!({ "if": { "minimum": 1 }, "then": { "required": ["Port"] } });

        assert_eq!(
            unrepresentable_fragment_constructs(&fragment),
            vec![
                r#"fragment.if uses keywords the condition compiler does not represent: ["minimum"]"#.to_string(),
                "fragment.if states no condition".to_string(),
            ]
        );
    }

    #[test]
    fn fragment_audit_reports_values_the_compiler_would_skip() {
        let fragment = json!({
            "type": "integerish",
            "properties": {
                "Size": { "minimum": "1", "minLength": -1, "enum": [], "multipleOf": 0 }
            },
            "dependencies": { "Size": { "required": ["Unit"] } }
        });

        assert_eq!(
            unrepresentable_fragment_constructs(&fragment),
            vec![
                r#"fragment.type names types schema validation does not enforce: ["integerish"]"#.to_string(),
                "fragment.properties.Size.minimum must be a number".to_string(),
                "fragment.properties.Size.minLength must be a non-negative integer".to_string(),
                "fragment.properties.Size.enum must be a non-empty array".to_string(),
                "fragment.properties.Size.multipleOf must be a positive number".to_string(),
                "fragment.dependencies.Size must be an array of property names; schema-form dependencies do not compile"
                    .to_string(),
            ]
        );
    }
}

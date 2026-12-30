//! Backward-compatible public compiled-schema API.
//!
//! These records retain their published field layout so existing exhaustive
//! struct literals continue to compile. The generator and runtime use the
//! richer model in [`crate::schema_compiler`]; public compiler functions
//! convert that model back to this compatibility representation.

use crate::schema_compiler as internal;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Named constants retained as part of the published compiler vocabulary.
/// Internal generation uses [`crate::schema_compiler::keywords`].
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

/// Compiles a raw provider schema with [`RefSiblings::Enforce`].
pub fn compile_schema(type_name: &str, raw: &serde_json::Value) -> CompiledSchema {
    compile_schema_with(type_name, raw, RefSiblings::Enforce)
}

/// Compiles a raw provider schema while preserving the published representation.
pub fn compile_schema_with(type_name: &str, raw: &serde_json::Value, ref_siblings: RefSiblings) -> CompiledSchema {
    internal::compile_schema_with(type_name, raw, ref_siblings.into()).into()
}

/// Compiles a conditional schema while preserving the published representation.
pub fn compile_condition_schema(raw: &serde_json::Value, ref_siblings: RefSiblings) -> ConditionSchema {
    internal::compile_condition_schema(raw, ref_siblings.into()).into()
}

/// Returns unsupported resource-root conditionals using the current compiler.
pub fn unsupported_root_conditionals(type_name: &str, raw: &serde_json::Value) -> Vec<String> {
    internal::unsupported_root_conditionals(type_name, raw)
}

impl From<RefSiblings> for internal::RefSiblings {
    fn from(source: RefSiblings) -> Self {
        match source {
            RefSiblings::Enforce => Self::Enforce,
            RefSiblings::Ignore => Self::Ignore,
        }
    }
}

impl From<internal::PropType> for PropType {
    fn from(source: internal::PropType) -> Self {
        match source {
            internal::PropType::Single(name) => Self::Single(name),
            internal::PropType::Multi(names) => Self::Multi(names),
        }
    }
}

fn convert_properties(source: BTreeMap<String, internal::PropSchema>) -> BTreeMap<String, PropSchema> {
    source.into_iter().map(|(name, schema)| (name, schema.into())).collect()
}

impl From<internal::ConditionSchema> for ConditionSchema {
    fn from(source: internal::ConditionSchema) -> Self {
        let internal::ConditionSchema {
            constant: _,
            value_schema: _,
            properties,
            required,
            absent,
            prop_type,
            all_of,
            any_of,
            one_of,
            not,
        } = source;
        Self {
            properties: convert_properties(properties),
            required,
            absent,
            prop_type: prop_type.map(Into::into),
            all_of: all_of.into_iter().map(Into::into).collect(),
            any_of: any_of.into_iter().map(Into::into).collect(),
            one_of: one_of.into_iter().map(Into::into).collect(),
            not: not.map(|condition| Box::new((*condition).into())),
        }
    }
}

impl From<internal::IfThenElse> for IfThenElse {
    fn from(source: internal::IfThenElse) -> Self {
        let internal::IfThenElse { source: _, condition, then_schema, else_schema, diagnostic_rule: _ } = source;
        Self {
            condition: condition.into(),
            then_schema: then_schema.map(Into::into),
            else_schema: else_schema.map(Into::into),
        }
    }
}

impl From<internal::PropSchema> for PropSchema {
    fn from(source: internal::PropSchema) -> Self {
        let internal::PropSchema {
            diagnostic_rule: _,
            boolean_schema: _,
            ref_name,
            prop_type,
            enum_values,
            enum_case_insensitive,
            not_enum,
            not_schema: _,
            contains: _,
            property_names: _,
            const_value,
            pattern,
            minimum,
            maximum,
            exclusive_minimum,
            exclusive_maximum,
            multiple_of,
            min_length,
            max_length,
            min_items,
            max_items,
            unique_items,
            unique_keys: _,
            min_properties,
            max_properties,
            format,
            properties,
            required,
            additional_properties,
            pattern_properties,
            items,
            all_of,
            any_of,
            one_of,
            if_then_else,
            dependent_required,
            dependent_excluded,
            schema_dependencies: _,
            required_or,
            required_xor,
        } = source;
        Self {
            ref_name,
            prop_type: prop_type.map(Into::into),
            enum_values,
            enum_case_insensitive,
            not_enum,
            const_value,
            pattern,
            minimum,
            maximum,
            exclusive_minimum,
            exclusive_maximum,
            multiple_of,
            min_length,
            max_length,
            min_items,
            max_items,
            unique_items,
            min_properties,
            max_properties,
            format,
            properties: convert_properties(properties),
            required,
            additional_properties,
            pattern_properties: convert_properties(pattern_properties),
            items: items.map(|schema| Box::new((*schema).into())),
            all_of: all_of.into_iter().map(Into::into).collect(),
            any_of: any_of.into_iter().map(Into::into).collect(),
            one_of: one_of.into_iter().map(Into::into).collect(),
            if_then_else: if_then_else.into_iter().map(Into::into).collect(),
            dependent_required,
            dependent_excluded,
            required_or,
            required_xor,
        }
    }
}

impl From<internal::CompiledSchema> for CompiledSchema {
    fn from(source: internal::CompiledSchema) -> Self {
        let internal::CompiledSchema {
            type_name,
            properties,
            definitions,
            required,
            additional_properties,
            read_only_properties,
            write_only_properties,
            create_only_properties,
            deprecated_properties,
            conditional_create_only_properties,
            primary_identifier,
            replacement_strategy,
            documentation_url,
            source_url,
            all_of,
            any_of,
            one_of,
            if_then_else,
            dependent_required,
            dependent_excluded,
            schema_dependencies: _,
            required_or,
            required_xor,
        } = source;
        Self {
            type_name,
            properties: convert_properties(properties),
            definitions: convert_properties(definitions),
            required,
            additional_properties,
            read_only_properties,
            write_only_properties,
            create_only_properties,
            deprecated_properties,
            conditional_create_only_properties,
            primary_identifier,
            replacement_strategy,
            documentation_url,
            source_url,
            all_of: all_of.into_iter().map(Into::into).collect(),
            any_of: any_of.into_iter().map(Into::into).collect(),
            one_of: one_of.into_iter().map(Into::into).collect(),
            if_then_else: if_then_else.into_iter().map(Into::into).collect(),
            dependent_required,
            dependent_excluded,
            required_or,
            required_xor,
        }
    }
}

//! One grammar for the extension fragments that schema validation evaluates at
//! their reviewed targets, and the build-time join that binds every reviewed
//! `schema_evaluated` owner to the fragment content its review digested.
//!
//! The build script compiles this file by path and the library exposes it as a
//! module, so the maintenance ownership gate and the build accept and reject
//! fragments through the same [`compile_fragment`]: a decision that passes the
//! gate cannot fail the build, and the reverse. Each derived application
//! carries its fragment verbatim for the same compiler to read at runtime. The
//! grammar differs from the compiled provider-schema model on purpose (a
//! `false` property schema and a general `not` are evaluable here, `items` and
//! `patternProperties` are not), so it keeps its own keyword vocabulary instead
//! of the compiler's. It depends only on `serde_json`, the leaf `rule_data`
//! module and the `template-model` pattern compiler, because the build script
//! links nothing else; a `pattern` is compiled with the compiler the evaluator
//! uses at runtime, so the build refuses every pattern the runtime could not
//! apply.

use crate::rule_data::{PathSegment, ResourcePropertyPath};
use serde::de::{DeserializeSeed, Error as _, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use template_model::compile_pattern;

const PROPERTIES: &str = "properties";
const REQUIRED: &str = "required";
const TYPE: &str = "type";
const ENUM: &str = "enum";
const CONST: &str = "const";
const PATTERN: &str = "pattern";
const MINIMUM: &str = "minimum";
const MAXIMUM: &str = "maximum";
const EXCLUSIVE_MINIMUM: &str = "exclusiveMinimum";
const EXCLUSIVE_MAXIMUM: &str = "exclusiveMaximum";
const MIN_LENGTH: &str = "minLength";
const MAX_LENGTH: &str = "maxLength";
const MIN_ITEMS: &str = "minItems";
const MAX_ITEMS: &str = "maxItems";
const ALL_OF: &str = "allOf";
const ANY_OF: &str = "anyOf";
const NOT: &str = "not";
const IF: &str = "if";
const THEN: &str = "then";
const ELSE: &str = "else";
const ADDITIONAL_PROPERTIES: &str = "additionalProperties";

/// Annotations with no validation meaning, ignored wherever they appear.
const ANNOTATIONS: &[&str] = &["description", "title", "$comment"];

const TYPE_NAMES: &[(&str, TypeName)] = &[
    ("string", TypeName::String),
    ("integer", TypeName::Integer),
    ("number", TypeName::Number),
    ("boolean", TypeName::Boolean),
    ("object", TypeName::Object),
    ("array", TypeName::Array),
];

/// A reviewed fragment compiled into the constructs the targeted evaluator
/// applies to each instance of a target. Every assertion must hold; an empty
/// list accepts every instance.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FragmentSchema {
    pub assertions: Vec<Assertion>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Assertion {
    /// Each named member, when present, must satisfy its schema.
    Properties(BTreeMap<String, PropertyAssertion>),
    /// Every named member must be present.
    Required(Vec<String>),
    /// The instance value itself must satisfy the constraint.
    Value(ValueConstraint),
    AllOf(Vec<FragmentSchema>),
    /// `then` applies when the condition holds and `otherwise` when it fails;
    /// a missing branch accepts.
    Conditional {
        condition: Condition,
        then: Option<Branch>,
        otherwise: Option<Branch>,
    },
    /// No listed member set may be fully present: the `not`/`anyOf`/`required`
    /// exclusivity idiom.
    NoneOfRequired(Vec<Vec<String>>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PropertyAssertion {
    /// A `false` schema: the member must be absent.
    Forbidden,
    Schema(FragmentSchema),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Branch {
    /// A `false` schema: every instance that reaches the branch is invalid.
    Invalid,
    Schema(FragmentSchema),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValueConstraint {
    Enum(Vec<Scalar>),
    Const(Scalar),
    Pattern(String),
    Minimum(i64),
    Maximum(i64),
    ExclusiveMinimum(i64),
    ExclusiveMaximum(i64),
    MinLength(u64),
    MaxLength(u64),
    MinItems(u64),
    MaxItems(u64),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scalar {
    String(String),
    Integer(i64),
    Boolean(bool),
}

/// A predicate over one instance; every member must hold, so an empty list
/// always holds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Condition {
    pub predicates: Vec<Predicate>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Predicate {
    /// Each named member, when present, must satisfy its condition.
    Properties(BTreeMap<String, PropertyCondition>),
    Required(Vec<String>),
    Type(Vec<TypeName>),
    Value(ValueConstraint),
    AllOf(Vec<Condition>),
    AnyOf(Vec<Condition>),
    Not(Box<Condition>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PropertyCondition {
    /// A `false` schema: the member is absent.
    Absent,
    Schema(Condition),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TypeName {
    String,
    Integer,
    Number,
    Boolean,
    Object,
    Array,
}

/// Why a fragment is outside the grammar. `pointer` is the JSON pointer of the
/// offending value within the fragment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GrammarError {
    /// A keyword the targeted evaluator has no semantics for.
    Unsupported { pointer: String, keyword: String },
    /// A grammar keyword whose value is not of the shape the evaluator applies.
    Malformed { pointer: String, expectation: String },
    /// A `pattern` the runtime pattern compiler cannot compile, so the
    /// evaluator could never apply it.
    UncompilablePattern { pointer: String, pattern: String },
}

impl fmt::Display for GrammarError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GrammarError::Unsupported { pointer, keyword } => write!(
                f,
                "uses \"{keyword}\" at {}, which the targeted evaluator does not evaluate; change the disposition to \
                 dedicated_rule or not_enforced with a reason",
                describe_pointer(pointer)
            ),
            GrammarError::Malformed { pointer, expectation } => {
                write!(f, "states a value at {} that must be {expectation}", describe_pointer(pointer))
            }
            GrammarError::UncompilablePattern { pointer, pattern } => {
                write!(f, "states the pattern '{pattern}', which does not compile, at {}", describe_pointer(pointer))
            }
        }
    }
}

impl std::error::Error for GrammarError {}

/// Why a fragment has no canonical digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CanonicalError {
    /// The extractor digests Python's float spelling, which the canonical
    /// serializer here does not reproduce, so a non-integer number has no
    /// digest both sides agree on.
    NonIntegerNumber {
        pointer: String,
        number: String,
    },
    Unserializable(String),
}

impl fmt::Display for CanonicalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CanonicalError::NonIntegerNumber { pointer, number } => write!(
                f,
                "has the non-integer number {number} at {}; canonical digest parity with the extractor is undefined \
                 for non-integer numbers",
                describe_pointer(pointer)
            ),
            CanonicalError::Unserializable(detail) => write!(f, "cannot be serialized canonically: {detail}"),
        }
    }
}

impl std::error::Error for CanonicalError {}

/// Compiles a fragment into the grammar, or names the first construct outside
/// it. The fragment root is an assertion schema.
pub fn compile_fragment(fragment: &Value) -> Result<FragmentSchema, GrammarError> {
    compile_assertion_schema(fragment, "")
}

/// The bytes the extractor digests for a fragment: object keys sorted
/// recursively by code point and the compact separators `,` and `:`. Strings
/// escape identically in both serializers; a non-integer number does not, so it
/// is refused rather than digested differently.
pub fn canonical_json(value: &Value) -> Result<Vec<u8>, CanonicalError> {
    let sorted = sort_keys_recursively(value, "")?;
    serde_json::to_vec(&sorted).map_err(|error| CanonicalError::Unserializable(error.to_string()))
}

fn sort_keys_recursively(value: &Value, pointer: &str) -> Result<Value, CanonicalError> {
    match value {
        Value::Object(members) => {
            let ordered: BTreeMap<&String, &Value> = members.iter().collect();
            let mut sorted = Map::with_capacity(ordered.len());
            for (key, member) in ordered {
                sorted.insert(key.clone(), sort_keys_recursively(member, &child_pointer(pointer, key))?);
            }
            Ok(Value::Object(sorted))
        }
        Value::Array(items) => items
            .iter()
            .enumerate()
            .map(|(index, item)| sort_keys_recursively(item, &child_pointer(pointer, &index.to_string())))
            .collect::<Result<Vec<Value>, CanonicalError>>()
            .map(Value::Array),
        Value::Number(number) if number.is_f64() => {
            Err(CanonicalError::NonIntegerNumber { pointer: pointer.to_string(), number: number.to_string() })
        }
        scalar => Ok(scalar.clone()),
    }
}

fn compile_assertion_schema(schema: &Value, pointer: &str) -> Result<FragmentSchema, GrammarError> {
    let members = schema_members(schema, pointer)?;
    let mut assertions = Vec::new();
    for (keyword, value) in members {
        let value_pointer = child_pointer(pointer, keyword);
        let assertion = match keyword.as_str() {
            PROPERTIES => Assertion::Properties(compile_property_assertions(value, &value_pointer)?),
            REQUIRED => Assertion::Required(property_names(value, &value_pointer)?),
            ALL_OF => Assertion::AllOf(compile_schema_list(value, &value_pointer, compile_assertion_schema)?),
            NOT => Assertion::NoneOfRequired(compile_exclusivity(value, &value_pointer)?),
            IF | THEN | ELSE => continue,
            _ if is_annotation(keyword, value) => continue,
            keyword => match value_constraint(keyword, value, &value_pointer)? {
                Some(constraint) => Assertion::Value(constraint),
                None => return Err(unsupported(&value_pointer, keyword)),
            },
        };
        assertions.push(assertion);
    }
    if let Some(conditional) = compile_conditional(members, pointer)? {
        assertions.push(conditional);
    }
    Ok(FragmentSchema { assertions })
}

fn compile_conditional(members: &Map<String, Value>, pointer: &str) -> Result<Option<Assertion>, GrammarError> {
    let branch = |keyword: &str| {
        members.get(keyword).map(|schema| compile_branch(schema, &child_pointer(pointer, keyword))).transpose()
    };
    match (members.get(IF), members.contains_key(THEN) || members.contains_key(ELSE)) {
        (None, false) => Ok(None),
        (None, true) => Err(malformed(pointer, "a schema whose then/else branches follow an if condition")),
        (Some(_), false) => Err(malformed(pointer, "a schema whose if condition has a then or else branch")),
        (Some(condition), true) => Ok(Some(Assertion::Conditional {
            condition: compile_condition(condition, &child_pointer(pointer, IF))?,
            then: branch(THEN)?,
            otherwise: branch(ELSE)?,
        })),
    }
}

fn compile_branch(schema: &Value, pointer: &str) -> Result<Branch, GrammarError> {
    match schema {
        Value::Bool(false) => Ok(Branch::Invalid),
        Value::Bool(true) => Ok(Branch::Schema(FragmentSchema::default())),
        schema => compile_assertion_schema(schema, pointer).map(Branch::Schema),
    }
}

fn compile_property_assertions(
    properties: &Value,
    pointer: &str,
) -> Result<BTreeMap<String, PropertyAssertion>, GrammarError> {
    named_schemas(properties, pointer)?
        .map(|(name, schema, schema_pointer)| {
            let assertion = match schema {
                Value::Bool(false) => PropertyAssertion::Forbidden,
                Value::Bool(true) => PropertyAssertion::Schema(FragmentSchema::default()),
                schema => PropertyAssertion::Schema(compile_assertion_schema(schema, &schema_pointer)?),
            };
            Ok((name.clone(), assertion))
        })
        .collect()
}

fn compile_condition(condition: &Value, pointer: &str) -> Result<Condition, GrammarError> {
    let members = schema_members(condition, pointer)?;
    let mut predicates = Vec::new();
    for (keyword, value) in members {
        let value_pointer = child_pointer(pointer, keyword);
        let predicate = match keyword.as_str() {
            PROPERTIES => Predicate::Properties(compile_property_conditions(value, &value_pointer)?),
            REQUIRED => Predicate::Required(property_names(value, &value_pointer)?),
            TYPE => Predicate::Type(type_names(value, &value_pointer)?),
            ALL_OF => Predicate::AllOf(compile_schema_list(value, &value_pointer, compile_condition)?),
            ANY_OF => Predicate::AnyOf(compile_schema_list(value, &value_pointer, compile_condition)?),
            NOT => Predicate::Not(Box::new(compile_condition(value, &value_pointer)?)),
            _ if is_annotation(keyword, value) => continue,
            keyword => match value_constraint(keyword, value, &value_pointer)? {
                Some(constraint) => Predicate::Value(constraint),
                None => return Err(unsupported(&value_pointer, keyword)),
            },
        };
        predicates.push(predicate);
    }
    Ok(Condition { predicates })
}

fn compile_property_conditions(
    properties: &Value,
    pointer: &str,
) -> Result<BTreeMap<String, PropertyCondition>, GrammarError> {
    named_schemas(properties, pointer)?
        .map(|(name, schema, schema_pointer)| {
            let condition = match schema {
                Value::Bool(false) => PropertyCondition::Absent,
                Value::Bool(true) => PropertyCondition::Schema(Condition::default()),
                schema => PropertyCondition::Schema(compile_condition(schema, &schema_pointer)?),
            };
            Ok((name.clone(), condition))
        })
        .collect()
}

/// `not` in assertion position is evaluated only as the exclusivity idiom
/// `{"anyOf": [{"required": [...]}, ...]}` (or a single `{"required": [...]}`),
/// whose violation names the member that must not be present.
fn compile_exclusivity(negated: &Value, pointer: &str) -> Result<Vec<Vec<String>>, GrammarError> {
    let idiom = || {
        malformed(pointer, "the exclusivity idiom {\"anyOf\": [{\"required\": [...]}, ...]} or {\"required\": [...]}")
    };
    let required_names = |schema: &Value, schema_pointer: &str| -> Result<Vec<String>, GrammarError> {
        let members = schema_members(schema, schema_pointer)?;
        match sole_evaluated_keyword(members) {
            Some((REQUIRED, names)) => property_names(names, &child_pointer(schema_pointer, REQUIRED)),
            _ => Err(idiom()),
        }
    };
    let members = schema_members(negated, pointer)?;
    match sole_evaluated_keyword(members) {
        Some((REQUIRED, names)) => Ok(vec![property_names(names, &child_pointer(pointer, REQUIRED))?]),
        Some((ANY_OF, Value::Array(alternatives))) if !alternatives.is_empty() => alternatives
            .iter()
            .enumerate()
            .map(|(index, alternative)| {
                required_names(alternative, &child_pointer(&child_pointer(pointer, ANY_OF), &index.to_string()))
            })
            .collect(),
        _ => Err(idiom()),
    }
}

fn sole_evaluated_keyword(members: &Map<String, Value>) -> Option<(&str, &Value)> {
    let mut evaluated = members.iter().filter(|(keyword, value)| !is_annotation(keyword, value));
    match (evaluated.next(), evaluated.next()) {
        (Some((keyword, value)), None) => Some((keyword.as_str(), value)),
        _ => None,
    }
}

fn value_constraint(keyword: &str, value: &Value, pointer: &str) -> Result<Option<ValueConstraint>, GrammarError> {
    let constraint = match keyword {
        ENUM => ValueConstraint::Enum(scalar_list(value, pointer)?),
        CONST => ValueConstraint::Const(scalar(value, pointer)?),
        PATTERN => ValueConstraint::Pattern(compilable_pattern(value, pointer)?),
        MINIMUM => ValueConstraint::Minimum(integer(value, pointer)?),
        MAXIMUM => ValueConstraint::Maximum(integer(value, pointer)?),
        EXCLUSIVE_MINIMUM => ValueConstraint::ExclusiveMinimum(integer(value, pointer)?),
        EXCLUSIVE_MAXIMUM => ValueConstraint::ExclusiveMaximum(integer(value, pointer)?),
        MIN_LENGTH => ValueConstraint::MinLength(count(value, pointer)?),
        MAX_LENGTH => ValueConstraint::MaxLength(count(value, pointer)?),
        MIN_ITEMS => ValueConstraint::MinItems(count(value, pointer)?),
        MAX_ITEMS => ValueConstraint::MaxItems(count(value, pointer)?),
        _ => return Ok(None),
    };
    Ok(Some(constraint))
}

fn is_annotation(keyword: &str, value: &Value) -> bool {
    ANNOTATIONS.contains(&keyword) || (keyword == ADDITIONAL_PROPERTIES && *value == Value::Bool(true))
}

fn schema_members<'a>(schema: &'a Value, pointer: &str) -> Result<&'a Map<String, Value>, GrammarError> {
    schema.as_object().ok_or_else(|| malformed(pointer, "a schema object"))
}

/// The entries of a `properties` map with each schema's pointer.
fn named_schemas<'a>(
    properties: &'a Value,
    pointer: &'a str,
) -> Result<impl Iterator<Item = (&'a String, &'a Value, String)>, GrammarError> {
    let members =
        properties.as_object().ok_or_else(|| malformed(pointer, "an object mapping member names to schemas"))?;
    Ok(members.iter().map(move |(name, schema)| (name, schema, child_pointer(pointer, name))))
}

fn compile_schema_list<T>(
    schemas: &Value,
    pointer: &str,
    compile: fn(&Value, &str) -> Result<T, GrammarError>,
) -> Result<Vec<T>, GrammarError> {
    match schemas.as_array() {
        Some(schemas) if !schemas.is_empty() => schemas
            .iter()
            .enumerate()
            .map(|(index, schema)| compile(schema, &child_pointer(pointer, &index.to_string())))
            .collect(),
        _ => Err(malformed(pointer, "a non-empty array of schemas")),
    }
}

fn property_names(names: &Value, pointer: &str) -> Result<Vec<String>, GrammarError> {
    let expectation = "a non-empty array of distinct member names";
    let names = names.as_array().filter(|names| !names.is_empty()).ok_or_else(|| malformed(pointer, expectation))?;
    let mut distinct = BTreeSet::new();
    names
        .iter()
        .map(|name| match name.as_str() {
            Some(name) if !name.is_empty() && distinct.insert(name) => Ok(name.to_string()),
            _ => Err(malformed(pointer, expectation)),
        })
        .collect()
}

fn type_names(names: &Value, pointer: &str) -> Result<Vec<TypeName>, GrammarError> {
    let expectation = || {
        let known: Vec<&str> = TYPE_NAMES.iter().map(|(name, _)| *name).collect();
        malformed(pointer, &format!("a type name or non-empty array of type names from {known:?}"))
    };
    let listed = match names {
        Value::String(_) => std::slice::from_ref(names),
        Value::Array(names) if !names.is_empty() => names.as_slice(),
        _ => return Err(expectation()),
    };
    listed
        .iter()
        .map(|name| TYPE_NAMES.iter().find(|(known, _)| Some(*known) == name.as_str()).map(|(_, type_name)| *type_name))
        .collect::<Option<Vec<TypeName>>>()
        .ok_or_else(expectation)
}

fn scalar_list(values: &Value, pointer: &str) -> Result<Vec<Scalar>, GrammarError> {
    match values.as_array() {
        Some(values) if !values.is_empty() => values
            .iter()
            .enumerate()
            .map(|(index, value)| scalar(value, &child_pointer(pointer, &index.to_string())))
            .collect(),
        _ => Err(malformed(pointer, "a non-empty array of string, integer, or boolean values")),
    }
}

fn scalar(value: &Value, pointer: &str) -> Result<Scalar, GrammarError> {
    match value {
        Value::String(text) => Ok(Scalar::String(text.clone())),
        Value::Bool(flag) => Ok(Scalar::Boolean(*flag)),
        Value::Number(_) => integer(value, pointer).map(Scalar::Integer),
        _ => Err(malformed(pointer, "a string, integer, or boolean value")),
    }
}

fn non_empty_string(value: &Value, pointer: &str) -> Result<String, GrammarError> {
    match value.as_str() {
        Some(text) if !text.is_empty() => Ok(text.to_string()),
        _ => Err(malformed(pointer, "a non-empty string")),
    }
}

fn compilable_pattern(value: &Value, pointer: &str) -> Result<String, GrammarError> {
    let pattern = non_empty_string(value, pointer)?;
    match compile_pattern(&pattern) {
        Some(_) => Ok(pattern),
        None => Err(GrammarError::UncompilablePattern { pointer: pointer.to_string(), pattern }),
    }
}

fn integer(value: &Value, pointer: &str) -> Result<i64, GrammarError> {
    match value {
        Value::Number(number) if number.is_f64() => Err(malformed(
            pointer,
            &format!(
                "an integer, not {number}; canonical digest parity with the extractor is undefined for non-integer \
                 numbers"
            ),
        )),
        Value::Number(number) => number.as_i64().ok_or_else(|| malformed(pointer, "an integer within the i64 range")),
        _ => Err(malformed(pointer, "an integer")),
    }
}

fn count(value: &Value, pointer: &str) -> Result<u64, GrammarError> {
    value.as_u64().ok_or_else(|| malformed(pointer, "a non-negative integer"))
}

fn unsupported(pointer: &str, keyword: &str) -> GrammarError {
    GrammarError::Unsupported { pointer: pointer.to_string(), keyword: keyword.to_string() }
}

fn malformed(pointer: &str, expectation: &str) -> GrammarError {
    GrammarError::Malformed { pointer: pointer.to_string(), expectation: expectation.to_string() }
}

fn child_pointer(parent: &str, token: &str) -> String {
    format!("{parent}/{}", escape_json_pointer_token(token))
}

fn describe_pointer(pointer: &str) -> &str {
    if pointer.is_empty() { "the fragment root" } else { pointer }
}

pub(crate) fn escape_json_pointer_token(token: &str) -> String {
    token.replace('~', "~0").replace('/', "~1")
}

pub(crate) fn segment_text(segment: &PathSegment) -> &str {
    match segment {
        PathSegment::Literal(name) => name,
        PathSegment::Wildcard => "*",
    }
}

/// How an owning rule decides where its fragment applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum FragmentBinding {
    /// The rule names the fragment through its JSON-schema base, which
    /// validates every keyword of the rule against it.
    EveryKeyword,
    /// The rule loads the fragment itself, and its own code selects the
    /// keywords the fragment applies to.
    RuleSelected,
}

/// How this project owns the check a fragment states at a decision's targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Disposition {
    /// A hand-written rule reports the check under the owner's rule id.
    DedicatedRule,
    /// Hand-written rules read the fragment as a data table rather than
    /// evaluating it as a schema.
    DataDocument,
    /// Schema validation evaluates the fragment against the value at each
    /// target and reports under the owner's rule id.
    SchemaEvaluated,
    /// Nothing enforces the check at the targets; the decision states why.
    NotEnforced,
}

/// The reviewed decisions, read by the ownership gate and the build through
/// the same types so a misspelled key fails both instead of silently passing
/// as agreement with the plan.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OwnershipDecisionsDocument {
    pub(crate) extension_ownership_decisions: Vec<FragmentDecision>,
}

/// The reviewed ownership of one fragment. `sha256` pins the fragment content
/// the review saw.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FragmentDecision {
    pub(crate) fragment: String,
    pub(crate) sha256: String,
    pub(crate) owners: Vec<OwnerDecision>,
}

impl FragmentDecision {
    pub(crate) fn validate(&self) -> Result<(), String> {
        validate_fragment_source(&self.fragment)?;
        validate_digest(&self.fragment, &self.sha256)?;
        if self.owners.is_empty() {
            return Err(format!("{}: a decision must name at least one owner", self.fragment));
        }
        let mut rule_ids = BTreeSet::new();
        for owner in &self.owners {
            validate_rule_id(&self.fragment, &owner.rule_id)?;
            if !rule_ids.insert(owner.rule_id.as_str()) {
                return Err(format!("{}: rule {} is decided twice", self.fragment, owner.rule_id));
            }
            owner.validate(&self.fragment)?;
        }
        Ok(())
    }
}

/// The reviewed decision for one owning rule, in the one shape both the
/// decisions and the certified plan record. `targets` are the keywords the
/// disposition holds at; `excluded_targets` are keywords the fragment
/// deliberately does not apply to in this project. Together they must name
/// every keyword of the rule, so a keyword cfn-lint adds is never bound
/// silently. Because the plan records the whole decision, no field of it can
/// change without the gate certifying it again.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OwnerDecision {
    pub(crate) rule_id: String,
    pub(crate) binding: FragmentBinding,
    pub(crate) disposition: Disposition,
    #[serde(default, deserialize_with = "present_reason", skip_serializing_if = "Option::is_none")]
    pub(crate) reason: Option<String>,
    pub(crate) targets: Vec<String>,
    #[serde(default, deserialize_with = "present_exclusions", skip_serializing_if = "Vec::is_empty")]
    pub(crate) excluded_targets: Vec<ExcludedTarget>,
}

/// The gate omits an absent reason, so an explicit `null` is a spelling no
/// certified record has.
fn present_reason<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<String>, D::Error> {
    match Option::<String>::deserialize(deserializer)? {
        Some(reason) => Ok(Some(reason)),
        None => Err(D::Error::custom("reason must be omitted when there is none, not null")),
    }
}

/// The gate omits an owner's exclusions when there are none, so an explicit
/// empty list is a spelling no certified record has.
fn present_exclusions<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<ExcludedTarget>, D::Error> {
    let exclusions = Vec::<ExcludedTarget>::deserialize(deserializer)?;
    if exclusions.is_empty() {
        return Err(D::Error::custom("excluded_targets must be omitted when nothing is excluded, not an empty list"));
    }
    Ok(exclusions)
}

impl OwnerDecision {
    fn validate(&self, fragment: &str) -> Result<(), String> {
        validate_target_list(fragment, &self.rule_id, &self.targets)?;
        for target in &self.targets {
            validate_target_path(fragment, &self.rule_id, "names the target", target)?;
        }
        validate_reason(fragment, &self.rule_id, self.disposition, self.reason.as_deref())?;
        let mut stated: BTreeSet<&str> = self.targets.iter().map(String::as_str).collect();
        for excluded in &self.excluded_targets {
            if excluded.target.trim().is_empty() {
                return Err(format!("{fragment}: rule {} excludes a blank target", self.rule_id));
            }
            validate_target_path(fragment, &self.rule_id, "excludes the target", &excluded.target)?;
            if excluded.reason.trim().is_empty() {
                return Err(format!("{fragment}: rule {} excludes {} without a reason", self.rule_id, excluded.target));
            }
            if !stated.insert(excluded.target.as_str()) {
                return Err(format!(
                    "{fragment}: rule {} states the target {} more than once",
                    self.rule_id, excluded.target
                ));
            }
        }
        Ok(())
    }

    /// The decision as the certified plan records it: every field, with both
    /// target lists sorted. Nothing is de-duplicated, so a repeated entry still
    /// reaches the checks that reject it.
    fn canonical(&self) -> Self {
        let Self { rule_id, binding, disposition, reason, targets, excluded_targets } = self;
        let mut targets = targets.clone();
        targets.sort();
        let mut excluded_targets = excluded_targets.clone();
        excluded_targets.sort();
        Self {
            rule_id: rule_id.clone(),
            binding: *binding,
            disposition: *disposition,
            reason: reason.clone(),
            targets,
            excluded_targets,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ExcludedTarget {
    pub(crate) target: String,
    pub(crate) reason: String,
}

/// The plan the ownership gate certified: fragments keyed by source, each with
/// its reviewed digest and every owner decision whole, owners sorted by rule
/// id and target lists sorted. It is the sole ownership input of the join, so
/// an edit to the decisions ships nothing until a sync has re-certified it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CertifiedPlanDocument {
    pub(crate) extension_ownership: BTreeMap<String, CertifiedFragment>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CertifiedFragment {
    pub(crate) sha256: String,
    pub(crate) owners: Vec<OwnerDecision>,
}

impl CertifiedFragment {
    /// What the gate certifies for a decision that passes every gate.
    pub(crate) fn certify(decision: &FragmentDecision) -> Self {
        let mut owners: Vec<OwnerDecision> = decision.owners.iter().map(OwnerDecision::canonical).collect();
        owners.sort_by(|left, right| left.rule_id.cmp(&right.rule_id));
        Self { sha256: decision.sha256.clone(), owners }
    }
}

impl CertifiedPlanDocument {
    fn parse(plan: &Value) -> Result<Self, String> {
        let certified = Self::deserialize(plan)
            .map_err(|error| format!("the certified ownership plan does not have the expected shape: {error}"))?;
        certified.validate()?;
        Ok(certified)
    }

    /// Checks every invariant of the records a passing gate writes, so a
    /// hand-edited plan is refused even when the decisions were edited to
    /// agree with it. Evaluating owners are checked by the gate's plan reader
    /// and by the join.
    pub(crate) fn validate(&self) -> Result<(), String> {
        if self.extension_ownership.is_empty() {
            return Err("extension_ownership must not be empty".to_string());
        }
        let mut sources_by_digest: BTreeMap<&str, &str> = BTreeMap::new();
        for (source, fragment) in &self.extension_ownership {
            validate_fragment_source(source)?;
            validate_digest(source, &fragment.sha256)?;
            if let Some(certified_source) = sources_by_digest.insert(&fragment.sha256, source) {
                return Err(certified_under_two_sources(certified_source, source, &fragment.sha256));
            }
            if fragment.owners.is_empty() {
                return Err(format!("{source}: a planned fragment must name at least one owner"));
            }
            if !fragment.owners.windows(2).all(|pair| pair[0].rule_id < pair[1].rule_id) {
                return Err(format!("{source}: owners must be sorted by rule id without repeats"));
            }
            for owner in &fragment.owners {
                validate_rule_id(source, &owner.rule_id)?;
                owner.validate(source)?;
                if *owner != owner.canonical() {
                    return Err(format!(
                        "{source}: the targets and excluded targets of rule {} must be sorted without repeats",
                        owner.rule_id
                    ));
                }
            }
        }
        Ok(())
    }

    /// The plan the gate writes for these decisions when every gate passes,
    /// after the same per-decision checks the gate makes when it reads them.
    fn expected_from(decisions: &Value) -> Result<Self, String> {
        let reviewed = OwnershipDecisionsDocument::deserialize(decisions)
            .map_err(|error| format!("the reviewed ownership decisions do not have the expected shape: {error}"))?;
        let mut extension_ownership = BTreeMap::new();
        for decision in &reviewed.extension_ownership_decisions {
            decision.validate()?;
            if extension_ownership.insert(decision.fragment.clone(), CertifiedFragment::certify(decision)).is_some() {
                return Err(format!("{} is decided twice in the reviewed ownership decisions", decision.fragment));
            }
        }
        Ok(Self { extension_ownership })
    }
}

/// Fails when the reviewed decisions have changed since the ownership gate
/// certified the plan, comparing every field of every decision: the build
/// ships only the plan, so an edit that no sync has checked must be reported
/// instead of silently ignored.
pub fn verify_decisions_match_certified_plan(decisions: &Value, plan: &Value) -> Result<(), String> {
    let expected = CertifiedPlanDocument::expected_from(decisions)?;
    let certified = CertifiedPlanDocument::parse(plan)?;
    let mut sources: BTreeSet<&String> = expected.extension_ownership.keys().collect();
    sources.extend(certified.extension_ownership.keys());
    match sources
        .into_iter()
        .find(|source| expected.extension_ownership.get(*source) != certified.extension_ownership.get(*source))
    {
        None => Ok(()),
        Some(source) => Err(format!(
            "the reviewed decision for {source} differs from the certified plan in \
             generated/data/extension_ownership.json; run the maintenance sync so the ownership gate re-certifies \
             the plan before the build ships it"
        )),
    }
}

pub(crate) const SHA256_HEX_LENGTH: usize = 64;

/// cfn-lint rule ids carry an Error, Warning, or Informational prefix; it has no
/// Fatal severity.
const CFN_LINT_SEVERITY_PREFIXES: [char; 3] = ['E', 'W', 'I'];

const RULE_NUMBER_DIGITS: usize = 4;

pub(crate) fn validate_fragment_source(source: &str) -> Result<(), String> {
    let segments: Vec<&str> = source.split('/').collect();
    let is_directory_and_file = match segments.as_slice() {
        [directory, file] => !directory.is_empty() && !matches!(*directory, "." | "..") && file.len() > ".json".len(),
        _ => false,
    };
    if is_directory_and_file && source.ends_with(".json") && !source.contains('\\') {
        Ok(())
    } else {
        Err(format!("fragment path '{source}' must name <directory>/<file>.json below the extensions directory"))
    }
}

pub(crate) fn validate_digest(source: &str, digest: &str) -> Result<(), String> {
    if digest.len() == SHA256_HEX_LENGTH && digest.chars().all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c)) {
        Ok(())
    } else {
        Err(format!("{source}: sha256 must be {SHA256_HEX_LENGTH} lowercase hexadecimal characters, found '{digest}'"))
    }
}

pub(crate) fn validate_rule_id(source: &str, rule_id: &str) -> Result<(), String> {
    let mut characters = rule_id.chars();
    let has_cfn_lint_prefix = characters.next().is_some_and(|prefix| CFN_LINT_SEVERITY_PREFIXES.contains(&prefix));
    let number: Vec<char> = characters.collect();
    if has_cfn_lint_prefix && number.len() == RULE_NUMBER_DIGITS && number.iter().all(char::is_ascii_digit) {
        Ok(())
    } else {
        Err(format!(
            "{source}: '{rule_id}' is not a cfn-lint rule id; owners keep cfn-lint's E, W, or I id, never a Fatal one"
        ))
    }
}

pub(crate) fn validate_target_list(source: &str, rule_id: &str, targets: &[String]) -> Result<(), String> {
    if targets.is_empty() {
        return Err(format!("{source}: rule {rule_id} must name at least one target"));
    }
    let mut unique = BTreeSet::new();
    for target in targets {
        if target.trim().is_empty() {
            return Err(format!("{source}: rule {rule_id} names a blank target"));
        }
        if !unique.insert(target.as_str()) {
            return Err(format!("{source}: rule {rule_id} names the target {target} more than once"));
        }
    }
    Ok(())
}

fn validate_target_path(source: &str, rule_id: &str, role: &str, target: &str) -> Result<(), String> {
    ResourcePropertyPath::parse_including_properties_root(target)
        .map(|_| ())
        .map_err(|error| format!("{source}: rule {rule_id} {role} {target}, which does not parse: {error}"))
}

fn certified_under_two_sources(first_source: &str, second_source: &str, digest: &str) -> String {
    format!(
        "{first_source} and {second_source} certify the same fragment content (sha256 {digest}); one fragment is \
         certified under exactly one source"
    )
}

/// Fails on a member name repeated within one JSON object anywhere in
/// `document`, naming its pointer. A typed or `Value` reader keeps only the last
/// copy, so an ownership document must be checked before it is deserialized.
pub fn reject_repeated_members(document: &str) -> Result<(), String> {
    let mut deserializer = serde_json::Deserializer::from_str(document);
    UniqueMembers { pointer: String::new() }
        .deserialize(&mut deserializer)
        .and_then(|()| deserializer.end())
        .map_err(|error| error.to_string())
}

struct UniqueMembers {
    pointer: String,
}

impl<'de> DeserializeSeed<'de> for UniqueMembers {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for UniqueMembers {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("a JSON value")
    }

    fn visit_bool<E>(self, _: bool) -> Result<(), E> {
        Ok(())
    }

    fn visit_i64<E>(self, _: i64) -> Result<(), E> {
        Ok(())
    }

    fn visit_u64<E>(self, _: u64) -> Result<(), E> {
        Ok(())
    }

    fn visit_f64<E>(self, _: f64) -> Result<(), E> {
        Ok(())
    }

    fn visit_str<E>(self, _: &str) -> Result<(), E> {
        Ok(())
    }

    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut items: A) -> Result<(), A::Error> {
        let mut index = 0usize;
        while items.next_element_seed(UniqueMembers { pointer: format!("{}/{index}", self.pointer) })?.is_some() {
            index += 1;
        }
        Ok(())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut members: A) -> Result<(), A::Error> {
        let mut names = BTreeSet::new();
        while let Some(name) = members.next_key::<String>()? {
            let pointer = child_pointer(&self.pointer, &name);
            if !names.insert(name) {
                return Err(A::Error::custom(format!("the member {pointer} is repeated")));
            }
            members.next_value_seed(UniqueMembers { pointer })?;
        }
        Ok(())
    }
}

fn validate_reason(source: &str, rule_id: &str, disposition: Disposition, reason: Option<&str>) -> Result<(), String> {
    match (disposition, reason) {
        (Disposition::NotEnforced, Some(reason)) if !reason.trim().is_empty() => Ok(()),
        (Disposition::NotEnforced, _) => Err(format!("{source}: rule {rule_id} is not_enforced, which needs a reason")),
        (_, Some(_)) => Err(format!("{source}: only a not_enforced decision states a reason, but rule {rule_id} does")),
        (_, None) => Ok(()),
    }
}

/// The derived build artifact: one record per reviewed `schema_evaluated`
/// owner and bound target, sorted by resource type, target, owner, and
/// fragment so identical inputs serialize to identical bytes.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtensionApplicationsDocument {
    pub extension_applications: Vec<ExtensionApplication>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtensionApplication {
    /// The rule id the evaluator reports violations under.
    pub owner: String,
    /// The reviewed fragment's `<directory>/<file>.json` path.
    pub fragment: String,
    /// The canonical digest of `schema`, as the review recorded it.
    pub sha256: String,
    pub resource_type: String,
    /// The reviewed target's segments after the resource type: `Properties`
    /// first, then member names and `*` for every list index or map key.
    pub target: Vec<String>,
    /// The fragment verbatim; the evaluator compiles it with [`compile_fragment`].
    pub schema: Value,
}

/// Joins the certified ownership plan with the embedded extension fragments by
/// canonical digest, computed with `sha256_hex` over [`canonical_json`]. Every
/// `schema_evaluated` owner must match exactly one embedded fragment that
/// compiles under the grammar, every bound target must parse, no target of a
/// fragment may have two evaluating owners, no fragment may be joined under
/// two plan sources, and no owner may be applied at one target by two
/// fragments; anything else is an error naming
/// the fragment and owner so the plan can be re-certified.
pub fn derive_extension_applications(
    extensions: &Value,
    plan: &Value,
    sha256_hex: fn(&[u8]) -> String,
) -> Result<ExtensionApplicationsDocument, String> {
    let certified = CertifiedPlanDocument::parse(plan)?;
    let embedded = index_embedded_fragments(extensions, sha256_hex)?;
    let mut applications = join_certified_fragments(&certified, &embedded)?;
    applications.sort_by(|left, right| {
        (&left.resource_type, &left.target, &left.owner, &left.fragment).cmp(&(
            &right.resource_type,
            &right.target,
            &right.owner,
            &right.fragment,
        ))
    });
    reject_applications_from_two_fragments(&applications)?;
    Ok(ExtensionApplicationsDocument { extension_applications: applications })
}

/// The runtime store applies each owner at each target once, so two fragments
/// certifying one owner at one target would leave it no record to choose.
/// Expects `applications` sorted, which puts any such pair side by side.
fn reject_applications_from_two_fragments(applications: &[ExtensionApplication]) -> Result<(), String> {
    let applied_twice = applications.windows(2).find_map(|pair| match pair {
        [first, second]
            if (&first.resource_type, &first.target, &first.owner)
                == (&second.resource_type, &second.target, &second.owner) =>
        {
            Some((first, second))
        }
        _ => None,
    });
    match applied_twice {
        None => Ok(()),
        Some((first, second)) => Err(format!(
            "{} and {} both apply owner {} at Resources/{}/{}; exactly one fragment may apply an owner at a target",
            first.fragment,
            second.fragment,
            first.owner,
            first.resource_type,
            first.target.join("/")
        )),
    }
}

/// One embedded fragment joined under two plan sources would apply each of
/// its evaluations twice, so the join refuses it even for a plan that reached
/// it without the plan reader's checks.
fn join_certified_fragments(
    certified: &CertifiedPlanDocument,
    embedded: &EmbeddedFragments<'_>,
) -> Result<Vec<ExtensionApplication>, String> {
    let mut joined_sources: BTreeMap<&str, &str> = BTreeMap::new();
    let mut applications = Vec::new();
    for (source, fragment) in &certified.extension_ownership {
        reject_multiply_owned_targets(source, fragment)?;
        let evaluators: Vec<&OwnerDecision> =
            fragment.owners.iter().filter(|owner| owner.disposition == Disposition::SchemaEvaluated).collect();
        if evaluators.is_empty() {
            continue;
        }
        if let Some(joined_source) = joined_sources.insert(&fragment.sha256, source) {
            return Err(certified_under_two_sources(joined_source, source, &fragment.sha256));
        }
        for owner in evaluators {
            applications.extend(applications_for_owner(source, fragment, owner, embedded)?);
        }
    }
    Ok(applications)
}

/// The embedded fragments by canonical digest. A fragment with no canonical
/// form is listed instead of failing the whole index: only a reviewed owner
/// that needs it can turn that into an error, so an unreferenced fragment a
/// future sync adds never breaks the build on its own.
struct EmbeddedFragments<'a> {
    by_digest: BTreeMap<String, Vec<&'a Value>>,
    undigestable: Vec<String>,
}

fn index_embedded_fragments(
    extensions: &Value,
    sha256_hex: fn(&[u8]) -> String,
) -> Result<EmbeddedFragments<'_>, String> {
    let by_type = extensions
        .as_object()
        .ok_or_else(|| "the embedded extensions must map derived resource types to fragment arrays".to_string())?;
    let mut embedded = EmbeddedFragments { by_digest: BTreeMap::new(), undigestable: Vec::new() };
    for (derived_type, fragments) in by_type {
        let fragments = fragments
            .as_array()
            .ok_or_else(|| format!("the embedded extensions of {derived_type} must be an array of fragments"))?;
        for (index, fragment) in fragments.iter().enumerate() {
            match canonical_json(fragment) {
                Ok(canonical) => embedded.by_digest.entry(sha256_hex(&canonical)).or_default().push(fragment),
                Err(error) => embedded.undigestable.push(format!("{derived_type}[{index}] {error}")),
            }
        }
    }
    Ok(embedded)
}

/// Every disposition but `not_enforced` evaluates the fragment at its targets,
/// so two such owners at one target would report one check twice. A rule
/// certified twice counts as two owners, because each copy would emit its own
/// applications.
fn reject_multiply_owned_targets(source: &str, fragment: &CertifiedFragment) -> Result<(), String> {
    let mut evaluators: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for owner in fragment.owners.iter().filter(|owner| owner.disposition != Disposition::NotEnforced) {
        for target in &owner.targets {
            evaluators.entry(target.as_str()).or_default().push(owner.rule_id.as_str());
        }
    }
    match evaluators.iter().find(|(_, rule_ids)| rule_ids.len() > 1) {
        None => Ok(()),
        Some((target, rule_ids)) => Err(format!(
            "{source} (owners {}) is evaluated at {target} by more than one owner; exactly one owner may",
            rule_ids.join(", ")
        )),
    }
}

fn applications_for_owner(
    source: &str,
    fragment: &CertifiedFragment,
    owner: &OwnerDecision,
    embedded: &EmbeddedFragments<'_>,
) -> Result<Vec<ExtensionApplication>, String> {
    let context = format!("{source} (owner {})", owner.rule_id);
    let schema = match embedded.by_digest.get(&fragment.sha256).map(Vec::as_slice) {
        Some([schema]) => *schema,
        Some(matches) => {
            return Err(format!(
                "{context} is certified with sha256 {}, which matches {} embedded fragments",
                fragment.sha256,
                matches.len()
            ));
        }
        None => {
            let undigestable = match embedded.undigestable.as_slice() {
                [] => String::new(),
                listed => format!(", or the fragment could not be digested: {}", listed.join("; ")),
            };
            return Err(format!(
                "{context} is certified with sha256 {} but no embedded fragment has that digest; the plan is stale \
                 against generated/schema-validator/extensions.json{undigestable}",
                fragment.sha256
            ));
        }
    };
    compile_fragment(schema).map_err(|error| format!("{context} {error}"))?;
    if owner.targets.is_empty() {
        return Err(format!(
            "{context} binds no target; a schema_evaluated owner must bind at least one target or become not_enforced"
        ));
    }
    let mut bound = BTreeSet::new();
    owner
        .targets
        .iter()
        .map(|target| {
            if !bound.insert(target.as_str()) {
                return Err(format!("{context} names the target {target} more than once"));
            }
            let path = ResourcePropertyPath::parse_including_properties_root(target)
                .map_err(|error| format!("{context} names the target {target}, which does not parse: {error}"))?;
            Ok(ExtensionApplication {
                owner: owner.rule_id.clone(),
                fragment: source.to_string(),
                sha256: fragment.sha256.clone(),
                resource_type: path.resource_type,
                target: path.segments.iter().map(|segment| segment_text(segment).to_string()).collect(),
                schema: schema.clone(),
            })
        })
        .collect()
}

/// Lowercase hex, the spelling the reviewed decisions record; the build script
/// has its own copy because it links the library's modules by path only.
#[cfg(test)]
pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(bytes).iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// The digest the extractor recorded for `{"enum":["ipsec.1"]}`.
    const VPN_GATEWAY_TYPE_DIGEST: &str = "e293665a27b2be42c03939e1bcfaec03774082d4ff08560d615b303c74b35794";
    const SHA256_HEX_LENGTH: usize = 64;
    const QUEUE_FRAGMENT: &str = "aws_test_queue/redrive_policy.json";
    const QUEUE_PROPERTIES: &str = "Resources/AWS::Test::Queue/Properties";
    const QUEUE_REDRIVE_POLICY: &str = "Resources/AWS::Test::Queue/Properties/RedrivePolicy";
    const QUEUE_TAG_KEYS: &str = "Resources/AWS::Test::Queue/Properties/Tags/*/Key";
    const TOPIC_FRAGMENT: &str = "aws_test_topic/display_name.json";
    const TOPIC_PROPERTIES: &str = "Resources/AWS::Test::Topic/Properties";
    const TYPE_NAME_EXPECTATION: &str = "a type name or non-empty array of type names from [\"string\", \"integer\", \
                                         \"number\", \"boolean\", \"object\", \"array\"]";
    const UNENFORCED_REASON: &str = "nothing reads tag keys yet";
    const EXCLUSIVITY_EXPECTATION: &str =
        "the exclusivity idiom {\"anyOf\": [{\"required\": [...]}, ...]} or {\"required\": [...]}";

    fn committed_extensions() -> Value {
        serde_json::from_str(include_str!("../generated/schema-validator/extensions.json"))
            .expect("the synced extensions parse")
    }

    fn committed_decisions() -> Value {
        serde_json::from_str(include_str!("../handwritten/extension_ownership_decisions.json"))
            .expect("the reviewed decisions parse")
    }

    fn committed_plan() -> Value {
        serde_json::from_str(include_str!("../generated/data/extension_ownership.json"))
            .expect("the certified plan parses")
    }

    fn digest(fragment: &Value) -> String {
        sha256_hex(&canonical_json(fragment).expect("the fragment digests"))
    }

    fn queue_fragment() -> Value {
        json!({
            "if": { "required": ["RedrivePolicy"] },
            "then": { "properties": { "RedrivePolicy": { "required": ["maxReceiveCount"] } } }
        })
    }

    fn topic_fragment() -> Value {
        json!({ "properties": { "DisplayName": { "maxLength": 100 } } })
    }

    fn extensions() -> Value {
        json!({ "Aws::Test::Queue": [queue_fragment()], "Aws::Test::Topic": [topic_fragment()] })
    }

    /// An owner as the reviewed decisions and the certified plan both spell
    /// it; a `not_enforced` owner carries the reason it needs.
    fn owner(rule_id: &str, disposition: &str, targets: &[&str]) -> Value {
        let mut owner =
            json!({ "rule_id": rule_id, "binding": "every_keyword", "disposition": disposition, "targets": targets });
        if disposition == "not_enforced" {
            owner["reason"] = json!(UNENFORCED_REASON);
        }
        owner
    }

    fn decisions(queue_owners: Vec<Value>, topic_owners: Vec<Value>) -> Value {
        json!({
            "extension_ownership_decisions": [
                { "fragment": QUEUE_FRAGMENT, "sha256": digest(&queue_fragment()), "owners": queue_owners },
                { "fragment": TOPIC_FRAGMENT, "sha256": digest(&topic_fragment()), "owners": topic_owners }
            ]
        })
    }

    /// A plan over both fixture fragments; an empty owner list leaves the
    /// fragment out, as a fragment the gate never saw would be.
    fn plan(queue_owners: Vec<Value>, topic_owners: Vec<Value>) -> Value {
        let mut extension_ownership = Map::new();
        for (fragment, schema, owners) in
            [(QUEUE_FRAGMENT, queue_fragment(), queue_owners), (TOPIC_FRAGMENT, topic_fragment(), topic_owners)]
        {
            if !owners.is_empty() {
                extension_ownership
                    .insert(fragment.to_string(), json!({ "sha256": digest(&schema), "owners": owners }));
            }
        }
        json!({ "extension_ownership": extension_ownership })
    }

    fn derive(extensions: &Value, plan: &Value) -> Result<ExtensionApplicationsDocument, String> {
        derive_extension_applications(extensions, plan, sha256_hex)
    }

    fn serialized(document: &ExtensionApplicationsDocument) -> Vec<u8> {
        serde_json::to_vec(document).expect("the applications serialize")
    }

    fn names(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| name.to_string()).collect()
    }

    fn properties<T>(entries: Vec<(&str, T)>) -> BTreeMap<String, T> {
        entries.into_iter().map(|(name, schema)| (name.to_string(), schema)).collect()
    }

    fn condition(predicates: Vec<Predicate>) -> Condition {
        Condition { predicates }
    }

    fn schema(assertions: Vec<Assertion>) -> FragmentSchema {
        FragmentSchema { assertions }
    }

    #[test]
    fn canonical_digest_matches_the_digest_the_extractor_recorded() {
        assert_eq!(digest(&json!({ "enum": ["ipsec.1"] })), VPN_GATEWAY_TYPE_DIGEST);
    }

    #[test]
    fn canonical_json_sorts_keys_recursively_and_keeps_array_order() {
        let unsorted = json!({ "b": [{ "z": 1, "y": [3, 2] }], "a": { "d": true, "c": null } });

        let canonical = canonical_json(&unsorted).expect("integers and strings digest");

        assert_eq!(canonical, br#"{"a":{"c":null,"d":true},"b":[{"y":[3,2],"z":1}]}"#);
    }

    #[test]
    fn canonical_json_escapes_strings_the_way_the_extractor_does() {
        let text = json!({ "k": "quote\" slash/ back\\ tab\t ctl\u{1f} del\u{7f} e\u{e9} line\u{2028}" });

        let canonical = canonical_json(&text).expect("strings digest");

        assert_eq!(
            String::from_utf8(canonical).expect("UTF-8"),
            "{\"k\":\"quote\\\" slash/ back\\\\ tab\\t ctl\\u001f del\u{7f} e\u{e9} line\u{2028}\"}"
        );
    }

    #[test]
    fn canonical_json_rejects_non_integer_numbers_at_their_pointer() {
        let fragment = json!({ "then": { "properties": { "Iops": { "maximum": 1.5 } } } });

        let error = canonical_json(&fragment).expect_err("a float has no digest both sides agree on");

        assert_eq!(
            error,
            CanonicalError::NonIntegerNumber {
                pointer: "/then/properties/Iops/maximum".to_string(),
                number: "1.5".to_string(),
            }
        );
        assert_eq!(
            error.to_string(),
            "has the non-integer number 1.5 at /then/properties/Iops/maximum; canonical digest parity with the \
             extractor is undefined for non-integer numbers"
        );
    }

    #[test]
    fn false_schemas_mean_absent_in_conditions_and_forbidden_in_assertions() {
        let cluster_member_backup_retention = json!({
            "allOf": [
                {
                    "if": { "required": ["DBClusterIdentifier"], "type": "object" },
                    "then": { "properties": { "BackupRetentionPeriod": false } }
                },
                {
                    "if": {
                        "properties": {
                            "DBClusterIdentifier": false,
                            "Engine": { "pattern": "^(?!aurora).*$", "type": "string" },
                            "SourceDBInstanceIdentifier": false
                        },
                        "required": ["Engine"],
                        "type": "object"
                    },
                    "then": { "properties": { "BackupRetentionPeriod": { "maximum": 35 } } }
                }
            ]
        });

        let compiled = compile_fragment(&cluster_member_backup_retention).expect("false schemas are evaluable");

        let engine_condition = condition(vec![
            Predicate::Value(ValueConstraint::Pattern("^(?!aurora).*$".to_string())),
            Predicate::Type(vec![TypeName::String]),
        ]);
        assert_eq!(
            compiled,
            schema(vec![Assertion::AllOf(vec![
                schema(vec![Assertion::Conditional {
                    condition: condition(vec![
                        Predicate::Required(names(&["DBClusterIdentifier"])),
                        Predicate::Type(vec![TypeName::Object]),
                    ]),
                    then: Some(Branch::Schema(schema(vec![Assertion::Properties(properties(vec![(
                        "BackupRetentionPeriod",
                        PropertyAssertion::Forbidden,
                    )]))]))),
                    otherwise: None,
                }]),
                schema(vec![Assertion::Conditional {
                    condition: condition(vec![
                        Predicate::Properties(properties(vec![
                            ("DBClusterIdentifier", PropertyCondition::Absent),
                            ("Engine", PropertyCondition::Schema(engine_condition)),
                            ("SourceDBInstanceIdentifier", PropertyCondition::Absent),
                        ])),
                        Predicate::Required(names(&["Engine"])),
                        Predicate::Type(vec![TypeName::Object]),
                    ]),
                    then: Some(Branch::Schema(schema(vec![Assertion::Properties(properties(vec![(
                        "BackupRetentionPeriod",
                        PropertyAssertion::Schema(schema(vec![Assertion::Value(ValueConstraint::Maximum(35))])),
                    )]))]))),
                    otherwise: None,
                }]),
            ])])
        );
    }

    #[test]
    fn negation_and_boolean_branches_compile_by_position() {
        let fragment = json!({
            "if": {
                "allOf": [
                    { "properties": { "Engine": { "type": "string" } }, "required": ["KmsKeyId", "Engine"] },
                    { "not": { "anyOf": [{ "required": ["SourceDBInstanceIdentifier"] }, { "required": ["SourceDbiResourceId"] }] } }
                ]
            },
            "then": false,
            "else": {
                "properties": { "StorageEncrypted": { "enum": ["true", "True", true] }, "Port": { "const": 6081 } },
                "not": { "anyOf": [{ "required": ["A", "B"] }, { "required": ["C"] }] },
                "description": "exclusive",
                "additionalProperties": true
            }
        });

        let compiled = compile_fragment(&fragment).expect("negation and false branches are evaluable");

        assert_eq!(
            compiled,
            schema(vec![Assertion::Conditional {
                condition: condition(vec![Predicate::AllOf(vec![
                    condition(vec![
                        Predicate::Properties(properties(vec![(
                            "Engine",
                            PropertyCondition::Schema(condition(vec![Predicate::Type(vec![TypeName::String])])),
                        )])),
                        Predicate::Required(names(&["KmsKeyId", "Engine"])),
                    ]),
                    condition(vec![Predicate::Not(Box::new(condition(vec![Predicate::AnyOf(vec![
                        condition(vec![Predicate::Required(names(&["SourceDBInstanceIdentifier"]))]),
                        condition(vec![Predicate::Required(names(&["SourceDbiResourceId"]))]),
                    ])])))]),
                ])]),
                then: Some(Branch::Invalid),
                otherwise: Some(Branch::Schema(schema(vec![
                    Assertion::Properties(properties(vec![
                        (
                            "Port",
                            PropertyAssertion::Schema(schema(vec![Assertion::Value(ValueConstraint::Const(
                                Scalar::Integer(6081),
                            ))])),
                        ),
                        (
                            "StorageEncrypted",
                            PropertyAssertion::Schema(schema(vec![Assertion::Value(ValueConstraint::Enum(vec![
                                Scalar::String("true".to_string()),
                                Scalar::String("True".to_string()),
                                Scalar::Boolean(true),
                            ]))])),
                        ),
                    ])),
                    Assertion::NoneOfRequired(vec![names(&["A", "B"]), names(&["C"])]),
                ]))),
            }])
        );
    }

    #[test]
    fn a_true_branch_or_property_schema_accepts_everything() {
        let fragment = json!({
            "if": { "required": ["CachePolicyId"] },
            "then": true,
            "else": { "properties": { "Any": true } }
        });

        let compiled = compile_fragment(&fragment).expect("true schemas are evaluable");

        assert_eq!(
            compiled,
            schema(vec![Assertion::Conditional {
                condition: condition(vec![Predicate::Required(names(&["CachePolicyId"]))]),
                then: Some(Branch::Schema(FragmentSchema::default())),
                otherwise: Some(Branch::Schema(schema(vec![Assertion::Properties(properties(vec![(
                    "Any",
                    PropertyAssertion::Schema(FragmentSchema::default()),
                )]))]))),
            }])
        );
    }

    #[test]
    fn unsupported_keywords_are_rejected_with_their_pointer() {
        let rejected = [
            (
                json!({ "if": { "required": ["Tags"] }, "then": { "properties": { "Tags": { "items": {} } } } }),
                "/then/properties/Tags/items",
                "items",
            ),
            (json!({ "patternProperties": { "^x": {} } }), "/patternProperties", "patternProperties"),
            (json!({ "oneOf": [{ "required": ["A"] }] }), "/oneOf", "oneOf"),
            (json!({ "if": { "oneOf": [{ "required": ["A"] }] }, "then": {} }), "/if/oneOf", "oneOf"),
            (json!({ "propertyNames": { "not": { "enum": ["AWS_REGION"] } } }), "/propertyNames", "propertyNames"),
            (json!({ "cfnGather": { "gather": {}, "schema": {} } }), "/cfnGather", "cfnGather"),
            (json!({ "properties": { "Role": { "$ref": "#/definitions/Arn" } } }), "/properties/Role/$ref", "$ref"),
            (json!({ "additionalProperties": false }), "/additionalProperties", "additionalProperties"),
            (json!({ "if": { "required": ["A"] }, "then": { "type": "string" } }), "/then/type", "type"),
            (
                json!({ "if": { "required": ["A"] }, "then": { "dependentExcluded": { "PackageType": ["Handler"] } } }),
                "/then/dependentExcluded",
                "dependentExcluded",
            ),
            (json!({ "multipleOf": 2 }), "/multipleOf", "multipleOf"),
            (json!({ "if": { "cfnContext": {} }, "then": {} }), "/if/cfnContext", "cfnContext"),
        ];

        for (fragment, pointer, keyword) in rejected {
            assert_eq!(
                compile_fragment(&fragment),
                Err(GrammarError::Unsupported { pointer: pointer.to_string(), keyword: keyword.to_string() }),
                "{fragment}"
            );
        }
        assert_eq!(
            compile_fragment(&json!({ "cfnGather": {} })).expect_err("unsupported").to_string(),
            "uses \"cfnGather\" at /cfnGather, which the targeted evaluator does not evaluate; change the disposition \
             to dedicated_rule or not_enforced with a reason"
        );
    }

    #[test]
    fn malformed_grammar_values_are_rejected_with_what_was_expected() {
        let rejected = [
            (json!(false), "", "a schema object"),
            (json!({ "allOf": [false] }), "/allOf/0", "a schema object"),
            (json!({ "allOf": [] }), "/allOf", "a non-empty array of schemas"),
            (json!({ "required": [] }), "/required", "a non-empty array of distinct member names"),
            (json!({ "required": ["A", "A"] }), "/required", "a non-empty array of distinct member names"),
            (json!({ "enum": [] }), "/enum", "a non-empty array of string, integer, or boolean values"),
            (json!({ "enum": [{ "x": 1 }] }), "/enum/0", "a string, integer, or boolean value"),
            (json!({ "const": null }), "/const", "a string, integer, or boolean value"),
            (json!({ "pattern": "" }), "/pattern", "a non-empty string"),
            (json!({ "minLength": -1 }), "/minLength", "a non-negative integer"),
            (json!({ "if": { "required": ["A"] } }), "", "a schema whose if condition has a then or else branch"),
            (json!({ "then": { "required": ["A"] } }), "", "a schema whose then/else branches follow an if condition"),
            (json!({ "if": { "type": "null" }, "then": {} }), "/if/type", TYPE_NAME_EXPECTATION),
            (json!({ "if": { "type": [] }, "then": {} }), "/if/type", TYPE_NAME_EXPECTATION),
            (json!({ "not": { "enum": ["A"] } }), "/not", EXCLUSIVITY_EXPECTATION),
            (json!({ "not": { "anyOf": [{ "properties": {} }] } }), "/not", EXCLUSIVITY_EXPECTATION),
            (json!({ "properties": [] }), "/properties", "an object mapping member names to schemas"),
        ];

        for (fragment, pointer, expectation) in rejected {
            assert_eq!(
                compile_fragment(&fragment),
                Err(GrammarError::Malformed { pointer: pointer.to_string(), expectation: expectation.to_string() }),
                "{fragment}"
            );
        }
    }

    #[test]
    fn non_integer_numbers_are_rejected_by_the_grammar_with_the_digest_reason() {
        let fragment =
            json!({ "if": { "required": ["Iops"] }, "then": { "properties": { "Iops": { "maximum": 1.5 } } } });

        let error = compile_fragment(&fragment).expect_err("a float is outside the grammar");

        assert_eq!(
            error.to_string(),
            "states a value at /then/properties/Iops/maximum that must be an integer, not 1.5; canonical digest \
             parity with the extractor is undefined for non-integer numbers"
        );
        assert!(compile_fragment(&json!({ "enum": [1.5] })).is_err(), "a float enum member is outside the grammar");
    }

    #[test]
    fn join_emits_one_record_per_bound_target_and_none_for_other_dispositions() {
        let plan = plan(
            vec![
                owner("E3603", "schema_evaluated", &[QUEUE_PROPERTIES, QUEUE_REDRIVE_POLICY]),
                owner("W3604", "not_enforced", &[QUEUE_TAG_KEYS]),
            ],
            vec![owner("E3605", "dedicated_rule", &[TOPIC_PROPERTIES])],
        );

        let derived = derive(&extensions(), &plan).expect("every owner joins");

        let record = |target: &[&str]| ExtensionApplication {
            owner: "E3603".to_string(),
            fragment: QUEUE_FRAGMENT.to_string(),
            sha256: digest(&queue_fragment()),
            resource_type: "AWS::Test::Queue".to_string(),
            target: names(target),
            schema: queue_fragment(),
        };
        assert_eq!(
            derived.extension_applications,
            vec![record(&["Properties"]), record(&["Properties", "RedrivePolicy"])]
        );
    }

    #[test]
    fn join_rejects_a_stale_digest_naming_fragment_and_owner() {
        let mut plan = plan(vec![owner("E3603", "schema_evaluated", &[QUEUE_PROPERTIES])], vec![]);
        plan["extension_ownership"][QUEUE_FRAGMENT]["sha256"] = json!("0".repeat(SHA256_HEX_LENGTH));

        let error = derive(&extensions(), &plan).expect_err("a stale plan must fail");

        assert_eq!(
            error,
            format!(
                "{QUEUE_FRAGMENT} (owner E3603) is certified with sha256 {} but no embedded fragment has that digest; \
                 the plan is stale against generated/schema-validator/extensions.json",
                "0".repeat(SHA256_HEX_LENGTH)
            )
        );
    }

    #[test]
    fn join_rejects_a_digest_shared_by_several_embedded_fragments() {
        let extensions = json!({ "Aws::Test::Queue": [queue_fragment()], "Aws::Test::Topic": [queue_fragment()] });
        let plan = plan(vec![owner("E3603", "schema_evaluated", &[QUEUE_PROPERTIES])], vec![]);

        let error = derive(&extensions, &plan).expect_err("an ambiguous digest must fail");

        assert_eq!(
            error,
            format!(
                "{QUEUE_FRAGMENT} (owner E3603) is certified with sha256 {}, which matches 2 embedded fragments",
                digest(&queue_fragment())
            )
        );
    }

    #[test]
    fn join_rejects_an_unparseable_target_naming_fragment_owner_and_target() {
        let plan = plan(vec![owner("E3603", "schema_evaluated", &["Resources/AWS::Test::Queue/Metadata"])], vec![]);

        let error = derive(&extensions(), &plan).expect_err("an unparseable target must fail");

        assert_eq!(
            error,
            format!(
                "{QUEUE_FRAGMENT}: rule E3603 names the target Resources/AWS::Test::Queue/Metadata, which does not \
                 parse: first segment after resource type must be 'Properties': Resources/AWS::Test::Queue/Metadata"
            )
        );
    }

    #[test]
    fn join_rejects_an_unsupported_keyword_naming_fragment_owner_and_pointer() {
        let itemized = json!({
            "if": { "required": ["Tags"] },
            "then": { "properties": { "Tags": { "items": { "required": ["Key"] } } } }
        });
        let extensions = json!({ "Aws::Test::Queue": [itemized] });
        let mut plan = plan(vec![owner("E3603", "schema_evaluated", &[QUEUE_PROPERTIES])], vec![]);
        plan["extension_ownership"][QUEUE_FRAGMENT]["sha256"] = json!(digest(&itemized));

        let error = derive(&extensions, &plan).expect_err("an unsupported keyword must fail");

        assert_eq!(
            error,
            format!(
                "{QUEUE_FRAGMENT} (owner E3603) uses \"items\" at /then/properties/Tags/items, which the targeted \
                 evaluator does not evaluate; change the disposition to dedicated_rule or not_enforced with a reason"
            )
        );
    }

    #[test]
    fn join_tolerates_a_non_integer_number_in_a_fragment_no_evaluated_owner_references() {
        let extensions = json!({
            "Aws::Test::Queue": [queue_fragment()],
            "Aws::Test::Topic": [{ "properties": { "Delay": { "maximum": 0.5 } } }]
        });
        let plan = plan(
            vec![owner("E3603", "schema_evaluated", &[QUEUE_PROPERTIES])],
            vec![owner("E3605", "dedicated_rule", &[TOPIC_PROPERTIES])],
        );

        let derived = derive(&extensions, &plan).expect("an unreferenced float must not break the build");

        assert_eq!(derived.extension_applications.len(), 1);
        assert_eq!(derived.extension_applications[0].owner, "E3603");
    }

    #[test]
    fn join_rejects_a_non_integer_number_in_the_fragment_an_evaluated_owner_references() {
        let fractional = json!({ "properties": { "Delay": { "maximum": 0.5 } } });
        let extensions = json!({ "Aws::Test::Queue": [queue_fragment()], "Aws::Test::Topic": [fractional] });
        let plan = plan(vec![], vec![owner("E3605", "schema_evaluated", &[TOPIC_PROPERTIES])]);

        let error = derive(&extensions, &plan).expect_err("the owner's fragment has no digest to join on");

        assert_eq!(
            error,
            format!(
                "{TOPIC_FRAGMENT} (owner E3605) is certified with sha256 {} but no embedded fragment has that digest; \
                 the plan is stale against generated/schema-validator/extensions.json, or the fragment could not be \
                 digested: Aws::Test::Topic[0] has the non-integer number 0.5 at /properties/Delay/maximum; canonical \
                 digest parity with the extractor is undefined for non-integer numbers",
                digest(&topic_fragment())
            )
        );
    }

    #[test]
    fn join_rejects_an_owner_that_binds_no_target_or_repeats_one() {
        let no_target = plan(vec![owner("E3603", "schema_evaluated", &[])], vec![]);
        let repeated = plan(vec![owner("E3603", "schema_evaluated", &[QUEUE_PROPERTIES, QUEUE_PROPERTIES])], vec![]);

        assert_eq!(
            derive(&extensions(), &no_target).expect_err("an owner without targets emits nothing"),
            format!("{QUEUE_FRAGMENT}: rule E3603 must name at least one target")
        );
        assert_eq!(
            derive(&extensions(), &repeated).expect_err("a repeated target would emit duplicate records"),
            format!("{QUEUE_FRAGMENT}: rule E3603 names the target {QUEUE_PROPERTIES} more than once")
        );
    }

    /// The join refuses what the plan reader already refuses, so a plan that
    /// reached it unchecked still cannot emit an application twice.
    #[test]
    fn join_itself_rejects_repeated_owners_and_targets_and_owners_without_targets() {
        let embedded_extensions = extensions();
        let embedded = index_embedded_fragments(&embedded_extensions, sha256_hex).expect("the fixture indexes");
        let certified = |owners: Vec<Value>| -> CertifiedFragment {
            serde_json::from_value(json!({ "sha256": digest(&queue_fragment()), "owners": owners }))
                .expect("the fragment has the certified shape")
        };
        let evaluator = owner("E3603", "schema_evaluated", &[QUEUE_PROPERTIES]);
        let repeated_owner = certified(vec![evaluator.clone(), evaluator]);
        let no_target = certified(vec![owner("E3603", "schema_evaluated", &[])]);
        let repeated_target =
            certified(vec![owner("E3603", "schema_evaluated", &[QUEUE_PROPERTIES, QUEUE_PROPERTIES])]);

        assert_eq!(
            reject_multiply_owned_targets(QUEUE_FRAGMENT, &repeated_owner),
            Err(format!(
                "{QUEUE_FRAGMENT} (owners E3603, E3603) is evaluated at {QUEUE_PROPERTIES} by more than one owner; \
                 exactly one owner may"
            ))
        );
        assert_eq!(
            applications_for_owner(QUEUE_FRAGMENT, &no_target, &no_target.owners[0], &embedded),
            Err(format!(
                "{QUEUE_FRAGMENT} (owner E3603) binds no target; a schema_evaluated owner must bind at least one \
                 target or become not_enforced"
            ))
        );
        assert_eq!(
            applications_for_owner(QUEUE_FRAGMENT, &repeated_target, &repeated_target.owners[0], &embedded),
            Err(format!("{QUEUE_FRAGMENT} (owner E3603) names the target {QUEUE_PROPERTIES} more than once"))
        );
        let unparseable = certified(vec![owner("E3603", "schema_evaluated", &["Resources/AWS::Test::Queue/Metadata"])]);
        assert_eq!(
            applications_for_owner(QUEUE_FRAGMENT, &unparseable, &unparseable.owners[0], &embedded),
            Err(format!(
                "{QUEUE_FRAGMENT} (owner E3603) names the target Resources/AWS::Test::Queue/Metadata, which does not \
                 parse: first segment after resource type must be 'Properties': Resources/AWS::Test::Queue/Metadata"
            ))
        );
    }

    #[test]
    fn join_itself_rejects_one_embedded_fragment_joined_under_two_sources() {
        let embedded_extensions = extensions();
        let embedded = index_embedded_fragments(&embedded_extensions, sha256_hex).expect("the fixture indexes");
        let copy = "aws_test_queue/redrive_policy_copy.json";
        let evaluated = json!({
            "sha256": digest(&queue_fragment()),
            "owners": [owner("E3603", "schema_evaluated", &[QUEUE_PROPERTIES])]
        });
        let unchecked: CertifiedPlanDocument =
            serde_json::from_value(json!({ "extension_ownership": { QUEUE_FRAGMENT: evaluated, copy: evaluated } }))
                .expect("the plan has the certified shape");

        assert_eq!(
            join_certified_fragments(&unchecked, &embedded),
            Err(format!(
                "{QUEUE_FRAGMENT} and {copy} certify the same fragment content (sha256 {}); one fragment is certified \
                 under exactly one source",
                digest(&queue_fragment())
            ))
        );
    }

    #[test]
    fn join_rejects_two_owners_evaluating_one_fragment_at_one_target() {
        let two_evaluators = plan(
            vec![
                owner("E3603", "schema_evaluated", &[QUEUE_PROPERTIES]),
                owner("E3606", "dedicated_rule", &[QUEUE_PROPERTIES, QUEUE_TAG_KEYS]),
            ],
            vec![],
        );
        let one_not_enforced = plan(
            vec![
                owner("E3603", "schema_evaluated", &[QUEUE_PROPERTIES]),
                owner("W3604", "not_enforced", &[QUEUE_PROPERTIES]),
            ],
            vec![],
        );

        assert_eq!(
            derive(&extensions(), &two_evaluators).expect_err("one check would be reported twice"),
            format!(
                "{QUEUE_FRAGMENT} (owners E3603, E3606) is evaluated at {QUEUE_PROPERTIES} by more than one owner; \
                 exactly one owner may"
            )
        );
        let derived = derive(&extensions(), &one_not_enforced).expect("an unenforced owner evaluates nothing");
        assert_eq!(derived.extension_applications.len(), 1);
    }

    #[test]
    fn join_rejects_one_owner_applied_at_one_target_by_two_fragments() {
        let retention = "aws_test_queue/message_retention.json";
        let retention_fragment = json!({ "properties": { "MessageRetentionPeriod": { "maximum": 1209600 } } });
        let extensions = json!({ "Aws::Test::Queue": [queue_fragment(), retention_fragment] });
        let evaluator = owner("E3603", "schema_evaluated", &[QUEUE_PROPERTIES]);
        let evaluated = |schema: &Value| json!({ "sha256": digest(schema), "owners": [evaluator] });
        let plan = json!({
            "extension_ownership": {
                QUEUE_FRAGMENT: evaluated(&queue_fragment()),
                retention: evaluated(&retention_fragment)
            }
        });

        let error = derive(&extensions, &plan).expect_err("the store could apply only one of the two");

        assert_eq!(
            error,
            format!(
                "{retention} and {QUEUE_FRAGMENT} both apply owner E3603 at {QUEUE_PROPERTIES}; exactly one fragment \
                 may apply an owner at a target"
            )
        );
    }

    #[test]
    fn patterns_compile_with_the_runtime_compiler_including_lookaround() {
        for pattern in ["^(?!aurora).*$", "(?<=arn:)aws", "^[a-z][a-z0-9-]{0,62}$"] {
            let fragment = json!({ "properties": { "Engine": { "pattern": pattern } } });

            let compiled = compile_fragment(&fragment).expect("the runtime compiler accepts the pattern");

            assert_eq!(
                compiled,
                schema(vec![Assertion::Properties(properties(vec![(
                    "Engine",
                    PropertyAssertion::Schema(schema(vec![Assertion::Value(ValueConstraint::Pattern(
                        pattern.to_string()
                    ))])),
                )]))]),
                "{pattern}"
            );
        }
    }

    #[test]
    fn uncompilable_patterns_are_rejected_at_their_pointer() {
        for pattern in ["(", "[z-a]", "a{2,1}"] {
            let fragment = json!({ "if": { "properties": { "Engine": { "pattern": pattern } } }, "then": {} });

            let error = compile_fragment(&fragment).expect_err("no engine compiles the pattern");

            assert_eq!(
                error,
                GrammarError::UncompilablePattern {
                    pointer: "/if/properties/Engine/pattern".to_string(),
                    pattern: pattern.to_string()
                }
            );
        }
    }

    #[test]
    fn join_rejects_an_uncompilable_pattern_naming_fragment_owner_and_pattern() {
        let unclosed = json!({ "properties": { "RedrivePolicy": { "pattern": "(" } } });
        let extensions = json!({ "Aws::Test::Queue": [unclosed] });
        let mut plan = plan(vec![owner("E3603", "schema_evaluated", &[QUEUE_PROPERTIES])], vec![]);
        plan["extension_ownership"][QUEUE_FRAGMENT]["sha256"] = json!(digest(&unclosed));

        let error = derive(&extensions, &plan).expect_err("the runtime could never apply the pattern");

        assert_eq!(
            error,
            format!(
                "{QUEUE_FRAGMENT} (owner E3603) states the pattern '(', which does not compile, at \
                 /properties/RedrivePolicy/pattern"
            )
        );
    }

    #[test]
    fn join_rejects_a_plan_whose_shape_the_gate_cannot_have_written() {
        let mut annotated = owner("E3603", "schema_evaluated", &[QUEUE_PROPERTIES]);
        annotated["note"] = json!("reviewed");
        let unknown_key = plan(vec![annotated], vec![]);
        let unknown_disposition = plan(vec![owner("E3603", "evaluated", &[QUEUE_PROPERTIES])], vec![]);
        let decisions_shape = decisions(vec![owner("E3603", "schema_evaluated", &[QUEUE_PROPERTIES])], vec![]);

        for (plan, expected) in [
            (unknown_key, "unknown field `note`"),
            (unknown_disposition, "unknown variant `evaluated`"),
            (decisions_shape, "unknown field `extension_ownership_decisions`"),
        ] {
            let error = derive(&extensions(), &plan).expect_err("a misshapen plan must fail");
            assert!(error.starts_with("the certified ownership plan does not have the expected shape: "), "{error}");
            assert!(error.contains(expected), "{error}");
        }
    }

    #[test]
    fn join_output_is_sorted_and_byte_stable_regardless_of_input_order() {
        let plan = plan(
            vec![owner("E3603", "schema_evaluated", &[QUEUE_PROPERTIES, QUEUE_REDRIVE_POLICY])],
            vec![owner("E3605", "schema_evaluated", &[TOPIC_PROPERTIES])],
        );
        let reversed_extensions =
            json!({ "Aws::Test::Topic": [topic_fragment()], "Aws::Test::Queue": [queue_fragment()] });

        let derived = derive(&extensions(), &plan).expect("joins");
        let first = serialized(&derived);
        let second = serialized(&derive(&extensions(), &plan).expect("joins again"));
        let reordered = serialized(&derive(&reversed_extensions, &plan).expect("joins"));

        assert_eq!(first, second, "two runs over the same inputs must serialize identically");
        assert_eq!(first, reordered, "input order must not reach the output");
        let order: Vec<(&str, Vec<&str>, &str)> = derived
            .extension_applications
            .iter()
            .map(|application| {
                (
                    application.resource_type.as_str(),
                    application.target.iter().map(String::as_str).collect(),
                    application.owner.as_str(),
                )
            })
            .collect();
        assert_eq!(
            order,
            vec![
                ("AWS::Test::Queue", vec!["Properties"], "E3603"),
                ("AWS::Test::Queue", vec!["Properties", "RedrivePolicy"], "E3603"),
                ("AWS::Test::Topic", vec!["Properties"], "E3605"),
            ]
        );
    }

    #[test]
    fn decisions_agree_with_the_plan_the_gate_writes_for_them() {
        let mut excluded = owner("E3603", "schema_evaluated", &[QUEUE_REDRIVE_POLICY, QUEUE_PROPERTIES]);
        excluded["excluded_targets"] = json!([{ "target": QUEUE_TAG_KEYS, "reason": "checked by a dedicated rule" }]);
        let decisions = decisions(
            vec![owner("W3604", "not_enforced", &[QUEUE_TAG_KEYS]), excluded],
            vec![owner("E3605", "dedicated_rule", &[TOPIC_PROPERTIES])],
        );
        let mut excluded_plan = owner("E3603", "schema_evaluated", &[QUEUE_PROPERTIES, QUEUE_REDRIVE_POLICY]);
        excluded_plan["excluded_targets"] =
            json!([{ "target": QUEUE_TAG_KEYS, "reason": "checked by a dedicated rule" }]);
        let plan = plan(
            vec![excluded_plan, owner("W3604", "not_enforced", &[QUEUE_TAG_KEYS])],
            vec![owner("E3605", "dedicated_rule", &[TOPIC_PROPERTIES])],
        );

        assert_eq!(verify_decisions_match_certified_plan(&decisions, &plan), Ok(()));
    }

    #[test]
    fn an_edited_decision_is_reported_against_the_certified_plan() {
        let certified = plan(
            vec![owner("E3603", "schema_evaluated", &[QUEUE_PROPERTIES])],
            vec![owner("E3605", "dedicated_rule", &[TOPIC_PROPERTIES])],
        );
        let agreeing = || {
            decisions(
                vec![owner("E3603", "schema_evaluated", &[QUEUE_PROPERTIES])],
                vec![owner("E3605", "dedicated_rule", &[TOPIC_PROPERTIES])],
            )
        };
        let mut new_disposition = agreeing();
        new_disposition["extension_ownership_decisions"][1]["owners"][0]["disposition"] = json!("schema_evaluated");
        let mut new_target = agreeing();
        new_target["extension_ownership_decisions"][0]["owners"][0]["targets"] = json!([QUEUE_REDRIVE_POLICY]);
        let mut new_digest = agreeing();
        new_digest["extension_ownership_decisions"][0]["sha256"] = json!("0".repeat(SHA256_HEX_LENGTH));
        let mut new_owner = agreeing();
        new_owner["extension_ownership_decisions"][0]["owners"].as_array_mut().expect("owners").push(owner(
            "E3607",
            "not_enforced",
            &[QUEUE_TAG_KEYS],
        ));
        let mut removed_fragment = agreeing();
        removed_fragment["extension_ownership_decisions"].as_array_mut().expect("decisions").pop();
        let mut added_fragment = agreeing();
        added_fragment["extension_ownership_decisions"].as_array_mut().expect("decisions").push(json!({
            "fragment": "aws_test_queue/new.json",
            "sha256": digest(&queue_fragment()),
            "owners": [owner("E3608", "not_enforced", &[QUEUE_PROPERTIES])]
        }));

        assert_eq!(verify_decisions_match_certified_plan(&agreeing(), &certified), Ok(()));
        for (edited, fragment) in [
            (new_disposition, TOPIC_FRAGMENT),
            (new_target, QUEUE_FRAGMENT),
            (new_digest, QUEUE_FRAGMENT),
            (new_owner, QUEUE_FRAGMENT),
            (removed_fragment, TOPIC_FRAGMENT),
            (added_fragment, "aws_test_queue/new.json"),
        ] {
            assert_eq!(
                verify_decisions_match_certified_plan(&edited, &certified),
                Err(format!(
                    "the reviewed decision for {fragment} differs from the certified plan in \
                     generated/data/extension_ownership.json; run the maintenance sync so the ownership gate \
                     re-certifies the plan before the build ships it"
                ))
            );
        }
    }

    #[test]
    fn committed_decisions_are_certified_by_the_committed_plan() {
        assert_eq!(verify_decisions_match_certified_plan(&committed_decisions(), &committed_plan()), Ok(()));
    }

    const EC2_BLOCK_DEVICES: &str = "aws_ec2_instance/blockdevicemappings.json";
    const INSTANCE_EBS: &str = "Resources/AWS::EC2::Instance/Properties/BlockDeviceMappings/*/Ebs";
    const LAUNCH_CONFIGURATION_EBS: &str =
        "Resources/AWS::AutoScaling::LaunchConfiguration/Properties/BlockDeviceMappings/*/Ebs";
    const LAUNCH_TEMPLATE_EBS: &str =
        "Resources/AWS::EC2::LaunchTemplate/Properties/LaunchTemplateData/BlockDeviceMappings/*/Ebs";

    fn committed_owner<'a>(decisions: &'a mut Value, rule_id: &str) -> &'a mut Value {
        committed_fragment(decisions)["owners"]
            .as_array_mut()
            .and_then(|owners| owners.iter_mut().find(|owner| owner["rule_id"] == rule_id))
            .expect("the committed decisions decide this owner")
    }

    fn committed_fragment(decisions: &mut Value) -> &mut Value {
        decisions["extension_ownership_decisions"]
            .as_array_mut()
            .and_then(|fragments| fragments.iter_mut().find(|fragment| fragment["fragment"] == EC2_BLOCK_DEVICES))
            .expect("the committed decisions decide the EC2 block device fragment")
    }

    fn differs_from_plan(fragment: &str) -> String {
        format!(
            "the reviewed decision for {fragment} differs from the certified plan in \
             generated/data/extension_ownership.json; run the maintenance sync so the ownership gate re-certifies \
             the plan before the build ships it"
        )
    }

    #[test]
    fn build_check_refuses_every_decision_edit_the_gate_judges() {
        let refused: Vec<(&str, fn(&mut Value), String)> = vec![
            (
                "binding changed to the other binding",
                |decisions| committed_owner(decisions, "E3671")["binding"] = json!("every_keyword"),
                differs_from_plan(EC2_BLOCK_DEVICES),
            ),
            (
                "binding changed to no binding",
                |decisions| committed_owner(decisions, "E3671")["binding"] = json!("sometimes"),
                "the reviewed ownership decisions do not have the expected shape: unknown variant `sometimes`, \
                 expected `every_keyword` or `rule_selected`"
                    .to_string(),
            ),
            (
                "exclusion added",
                |decisions| {
                    committed_owner(decisions, "W3672")["excluded_targets"] =
                        json!([{ "target": INSTANCE_EBS, "reason": "checked by a dedicated rule" }])
                },
                differs_from_plan(EC2_BLOCK_DEVICES),
            ),
            (
                "bound target also excluded",
                |decisions| {
                    committed_owner(decisions, "E3671")["excluded_targets"]
                        .as_array_mut()
                        .expect("exclusions")
                        .push(json!({ "target": INSTANCE_EBS, "reason": "checked elsewhere" }))
                },
                format!("{EC2_BLOCK_DEVICES}: rule E3671 states the target {INSTANCE_EBS} more than once"),
            ),
            (
                "exclusion removed",
                |decisions| {
                    committed_owner(decisions, "E3671").as_object_mut().expect("owner").remove("excluded_targets");
                },
                differs_from_plan(EC2_BLOCK_DEVICES),
            ),
            (
                "excluded target renamed",
                |decisions| {
                    committed_owner(decisions, "E3671")["excluded_targets"][0]["target"] =
                        json!(format!("{LAUNCH_CONFIGURATION_EBS}2"))
                },
                differs_from_plan(EC2_BLOCK_DEVICES),
            ),
            (
                "exclusion reason blanked",
                |decisions| committed_owner(decisions, "E3671")["excluded_targets"][0]["reason"] = json!("  "),
                format!("{EC2_BLOCK_DEVICES}: rule E3671 excludes {LAUNCH_CONFIGURATION_EBS} without a reason"),
            ),
            (
                "exclusion reason reworded",
                |decisions| {
                    committed_owner(decisions, "E3671")["excluded_targets"][0]["reason"] = json!("reviewed again")
                },
                differs_from_plan(EC2_BLOCK_DEVICES),
            ),
            (
                "target repeated",
                |decisions| {
                    committed_owner(decisions, "W3672")["targets"]
                        .as_array_mut()
                        .expect("targets")
                        .push(json!(LAUNCH_TEMPLATE_EBS))
                },
                format!("{EC2_BLOCK_DEVICES}: rule W3672 names the target {LAUNCH_TEMPLATE_EBS} more than once"),
            ),
            (
                "target bound and excluded",
                |decisions| {
                    committed_owner(decisions, "W3672")["excluded_targets"] =
                        json!([{ "target": LAUNCH_TEMPLATE_EBS, "reason": "checked elsewhere" }])
                },
                format!("{EC2_BLOCK_DEVICES}: rule W3672 states the target {LAUNCH_TEMPLATE_EBS} more than once"),
            ),
            (
                "owner decided twice",
                |decisions| {
                    let repeated = committed_owner(decisions, "W3672").clone();
                    committed_fragment(decisions)["owners"].as_array_mut().expect("owners").push(repeated);
                },
                format!("{EC2_BLOCK_DEVICES}: rule W3672 is decided twice"),
            ),
            (
                "fragment decided twice",
                |decisions| {
                    let repeated = committed_fragment(decisions).clone();
                    decisions["extension_ownership_decisions"].as_array_mut().expect("decisions").push(repeated);
                },
                format!("{EC2_BLOCK_DEVICES} is decided twice in the reviewed ownership decisions"),
            ),
            (
                "reason on an enforced owner",
                |decisions| committed_owner(decisions, "W3672")["reason"] = json!("evaluated as a schema"),
                format!("{EC2_BLOCK_DEVICES}: only a not_enforced decision states a reason, but rule W3672 does"),
            ),
        ];
        let accepted: Vec<(&str, fn(&mut Value))> = vec![
            ("owners reordered", |decisions| {
                committed_fragment(decisions)["owners"].as_array_mut().expect("owners").reverse()
            }),
            ("targets reordered", |decisions| {
                committed_owner(decisions, "W3672")["targets"].as_array_mut().expect("targets").reverse()
            }),
        ];

        for (edit, mutate, expected) in refused {
            let mut decisions = committed_decisions();
            mutate(&mut decisions);
            assert_eq!(
                verify_decisions_match_certified_plan(&decisions, &committed_plan()),
                Err(expected),
                "the build must refuse an uncertified edit: {edit}"
            );
        }
        for (edit, mutate) in accepted {
            let mut decisions = committed_decisions();
            mutate(&mut decisions);
            assert_eq!(
                verify_decisions_match_certified_plan(&decisions, &committed_plan()),
                Ok(()),
                "the gate certifies the same plan after an ordering-only edit: {edit}"
            );
        }
    }

    #[test]
    fn build_plan_reader_rejects_repeated_owners_even_when_decisions_agree() {
        let mut decisions = committed_decisions();
        let repeated = committed_owner(&mut decisions, "W3672").clone();
        committed_fragment(&mut decisions)["owners"].as_array_mut().expect("owners").push(repeated);
        let mut plan = committed_plan();
        let owners = plan["extension_ownership"][EC2_BLOCK_DEVICES]["owners"].as_array_mut().expect("owners");
        let repeated = owners.iter().find(|owner| owner["rule_id"] == "W3672").expect("W3672 is certified").clone();
        owners.push(repeated);
        let owners_must_be_unique = format!("{EC2_BLOCK_DEVICES}: owners must be sorted by rule id without repeats");

        assert_eq!(
            verify_decisions_match_certified_plan(&decisions, &plan),
            Err(format!("{EC2_BLOCK_DEVICES}: rule W3672 is decided twice"))
        );
        assert_eq!(derive(&committed_extensions(), &plan).map(|_| ()), Err(owners_must_be_unique));
    }

    #[test]
    fn build_plan_reader_rejects_one_fragment_certified_under_two_sources_even_when_decisions_agree() {
        const COPY: &str = "aws_ec2_instance_copy/blockdevicemappings.json";
        let mut decisions = committed_decisions();
        let mut copied_decision = committed_fragment(&mut decisions).clone();
        copied_decision["fragment"] = json!(COPY);
        decisions["extension_ownership_decisions"].as_array_mut().expect("decisions").push(copied_decision);
        let mut plan = committed_plan();
        let copied_fragment = plan["extension_ownership"][EC2_BLOCK_DEVICES].clone();
        let digest = copied_fragment["sha256"].as_str().expect("digest").to_string();
        plan["extension_ownership"][COPY] = copied_fragment;
        let certified_twice = format!(
            "{EC2_BLOCK_DEVICES} and {COPY} certify the same fragment content (sha256 {digest}); one fragment is \
             certified under exactly one source"
        );

        assert_eq!(verify_decisions_match_certified_plan(&decisions, &plan), Err(certified_twice.clone()));
        assert_eq!(derive(&committed_extensions(), &plan).map(|_| ()), Err(certified_twice));
    }

    #[test]
    fn ownership_documents_reject_repeated_members_before_they_collapse() {
        let repeated = [
            (r#"{"extension_ownership": {}, "extension_ownership": {}}"#, "/extension_ownership"),
            (r#"{"extension_ownership": {"a/b.json": {}, "a/b.json": {}}}"#, "/extension_ownership/a~1b.json"),
            (
                r#"{"extension_ownership_decisions": [{"owners": [{"rule_id": "E3603", "rule_id": "E3604"}]}]}"#,
                "/extension_ownership_decisions/0/owners/0/rule_id",
            ),
            (
                r#"{"x": [{"excluded_targets": [{"target": "t", "reason": "r", "\u0072eason": "s"}]}]}"#,
                "/x/0/excluded_targets/0/reason",
            ),
        ];

        for (document, pointer) in repeated {
            let error = reject_repeated_members(document).expect_err("a repeated member must be refused");
            assert!(error.starts_with(&format!("the member {pointer} is repeated at line 1 column")), "{error}");
        }
        assert_eq!(reject_repeated_members(include_str!("../handwritten/extension_ownership_decisions.json")), Ok(()));
        assert_eq!(reject_repeated_members(include_str!("../generated/data/extension_ownership.json")), Ok(()));
        assert!(reject_repeated_members("{} {}").is_err(), "trailing content is refused");
    }

    #[test]
    fn reordering_owners_targets_or_exclusions_keeps_decisions_certified() {
        let excluded = |exclusions: &[&str]| {
            let mut owner = owner("E3603", "schema_evaluated", &[QUEUE_PROPERTIES, QUEUE_REDRIVE_POLICY]);
            owner["excluded_targets"] = Value::Array(
                exclusions.iter().map(|target| json!({ "target": target, "reason": "checked elsewhere" })).collect(),
            );
            owner
        };
        let certified = plan(
            vec![excluded(&[QUEUE_TAG_KEYS, "Resources/AWS::Test::Queue/Properties/VisibilityTimeout"])],
            vec![owner("E3605", "dedicated_rule", &[TOPIC_PROPERTIES])],
        );
        let mut reordered_owner =
            excluded(&["Resources/AWS::Test::Queue/Properties/VisibilityTimeout", QUEUE_TAG_KEYS]);
        reordered_owner["targets"] = json!([QUEUE_REDRIVE_POLICY, QUEUE_PROPERTIES]);
        let reordered = decisions(vec![reordered_owner], vec![owner("E3605", "dedicated_rule", &[TOPIC_PROPERTIES])]);
        let mut unsorted_plan = certified.clone();
        unsorted_plan["extension_ownership"][QUEUE_FRAGMENT]["owners"][0]["excluded_targets"]
            .as_array_mut()
            .expect("exclusions")
            .reverse();

        assert_eq!(verify_decisions_match_certified_plan(&reordered, &certified), Ok(()));
        assert_eq!(
            verify_decisions_match_certified_plan(&reordered, &unsorted_plan),
            Err(format!(
                "{QUEUE_FRAGMENT}: the targets and excluded targets of rule E3603 must be sorted without repeats"
            )),
            "only the decisions may be unordered; the plan the gate writes is sorted"
        );
    }

    #[test]
    fn committed_plan_joins_every_schema_evaluated_owner_at_every_bound_target() {
        let extensions = committed_extensions();
        let plan = committed_plan();

        let derived = derive(&extensions, &plan).expect("the certified plan joins the committed fragments");

        let mut expected: Vec<(String, String, String)> = Vec::new();
        for (fragment, certified) in plan["extension_ownership"].as_object().expect("plan") {
            for owner in certified["owners"].as_array().expect("owners") {
                if owner["disposition"] != "schema_evaluated" {
                    continue;
                }
                let targets = owner["targets"].as_array().expect("targets");
                assert!(!targets.is_empty(), "{fragment} binds no target for {}", owner["rule_id"]);
                for target in targets {
                    expected.push((
                        owner["rule_id"].as_str().expect("rule id").to_string(),
                        fragment.clone(),
                        target.as_str().expect("target").to_string(),
                    ));
                }
            }
        }
        expected.sort();
        let mut actual: Vec<(String, String, String)> = derived
            .extension_applications
            .iter()
            .map(|application| {
                (
                    application.owner.clone(),
                    application.fragment.clone(),
                    format!("Resources/{}/{}", application.resource_type, application.target.join("/")),
                )
            })
            .collect();
        actual.sort();
        assert!(!expected.is_empty(), "the certified plan has at least one schema_evaluated owner");
        assert_eq!(actual, expected, "one record per schema_evaluated owner and bound target");
        for application in &derived.extension_applications {
            assert_eq!(
                digest(&application.schema),
                application.sha256,
                "{} carries the content its review digested",
                application.fragment
            );
            compile_fragment(&application.schema).unwrap_or_else(|error| panic!("{} {error}", application.fragment));
        }
        assert_eq!(
            serialized(&derived),
            serialized(&derive(&extensions, &plan).expect("joins again")),
            "the committed inputs derive byte-identical artifacts"
        );
    }
}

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
//! of the compiler's. It depends on nothing beyond `serde_json` and the leaf
//! `rule_data` module because the build script links nothing else.

use crate::rule_data::{PathSegment, ResourcePropertyPath};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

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
        PATTERN => ValueConstraint::Pattern(non_empty_string(value, pointer)?),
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

/// The reviewed decisions, read with the exact shape the ownership gate
/// accepts so a misspelled key fails the build instead of silently passing as
/// agreement with the plan. The gate validates the values; the build reads them
/// only to detect an edit the sync has not certified.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReviewedDecisionsDocument {
    extension_ownership_decisions: Vec<ReviewedFragment>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReviewedFragment {
    fragment: String,
    sha256: String,
    owners: Vec<ReviewedOwner>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReviewedOwner {
    rule_id: String,
    disposition: Disposition,
    targets: Vec<String>,
    #[allow(dead_code)]
    #[serde(default)]
    excluded_targets: Vec<ReviewedExclusion>,
    #[allow(dead_code)]
    binding: String,
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReviewedExclusion {
    #[allow(dead_code)]
    target: String,
    #[allow(dead_code)]
    reason: String,
}

/// The plan the ownership gate certified, read with the exact shape the gate
/// writes: fragments keyed by source, owners sorted by rule id, and only the
/// targets each owner binds. It is the sole ownership input of the join, so an
/// edit to the decisions ships nothing until a sync has re-certified it.
#[derive(Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct CertifiedPlanDocument {
    extension_ownership: BTreeMap<String, CertifiedFragment>,
}

#[derive(Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct CertifiedFragment {
    sha256: String,
    owners: Vec<CertifiedOwner>,
}

#[derive(Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct CertifiedOwner {
    rule_id: String,
    disposition: Disposition,
    #[serde(default)]
    reason: Option<String>,
    targets: Vec<String>,
}

impl CertifiedPlanDocument {
    fn parse(plan: &Value) -> Result<Self, String> {
        Self::deserialize(plan)
            .map_err(|error| format!("the certified ownership plan does not have the expected shape: {error}"))
    }

    /// The plan the gate writes for these decisions when every gate passes:
    /// the gate copies each decision's digest and owners, keeps only bound
    /// targets, and sorts owners and targets.
    fn expected_from(decisions: &Value) -> Result<Self, String> {
        let reviewed = ReviewedDecisionsDocument::deserialize(decisions)
            .map_err(|error| format!("the reviewed ownership decisions do not have the expected shape: {error}"))?;
        let mut extension_ownership = BTreeMap::new();
        for decision in reviewed.extension_ownership_decisions {
            let mut owners: Vec<CertifiedOwner> = decision
                .owners
                .into_iter()
                .map(|owner| {
                    let targets: BTreeSet<String> = owner.targets.into_iter().collect();
                    CertifiedOwner {
                        rule_id: owner.rule_id,
                        disposition: owner.disposition,
                        reason: owner.reason,
                        targets: targets.into_iter().collect(),
                    }
                })
                .collect();
            owners.sort_by(|left, right| left.rule_id.cmp(&right.rule_id));
            let certified = CertifiedFragment { sha256: decision.sha256, owners };
            if extension_ownership.insert(decision.fragment.clone(), certified).is_some() {
                return Err(format!("{} is decided twice in the reviewed ownership decisions", decision.fragment));
            }
        }
        Ok(Self { extension_ownership })
    }
}

/// Fails when the reviewed decisions have changed since the ownership gate
/// certified the plan: the build ships only the plan, so an edit that no sync
/// has checked must be reported instead of silently ignored.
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Disposition {
    DedicatedRule,
    DataDocument,
    SchemaEvaluated,
    NotEnforced,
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
/// compiles under the grammar, every bound target must parse, and no target of
/// a fragment may have two evaluating owners; anything else is an error naming
/// the fragment and owner so the plan can be re-certified.
pub fn derive_extension_applications(
    extensions: &Value,
    plan: &Value,
    sha256_hex: fn(&[u8]) -> String,
) -> Result<ExtensionApplicationsDocument, String> {
    let certified = CertifiedPlanDocument::parse(plan)?;
    let embedded = index_embedded_fragments(extensions, sha256_hex)?;
    let mut applications = Vec::new();
    for (source, fragment) in &certified.extension_ownership {
        reject_multiply_owned_targets(source, fragment)?;
        for owner in fragment.owners.iter().filter(|owner| owner.disposition == Disposition::SchemaEvaluated) {
            applications.extend(applications_for_owner(source, fragment, owner, &embedded)?);
        }
    }
    applications.sort_by(|left, right| {
        (&left.resource_type, &left.target, &left.owner, &left.fragment).cmp(&(
            &right.resource_type,
            &right.target,
            &right.owner,
            &right.fragment,
        ))
    });
    Ok(ExtensionApplicationsDocument { extension_applications: applications })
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
/// so two such owners at one target would report one check twice.
fn reject_multiply_owned_targets(source: &str, fragment: &CertifiedFragment) -> Result<(), String> {
    let mut evaluators: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for owner in fragment.owners.iter().filter(|owner| owner.disposition != Disposition::NotEnforced) {
        for target in &owner.targets {
            evaluators.entry(target.as_str()).or_default().insert(owner.rule_id.as_str());
        }
    }
    match evaluators.iter().find(|(_, rule_ids)| rule_ids.len() > 1) {
        None => Ok(()),
        Some((target, rule_ids)) => Err(format!(
            "{source} (owners {}) is evaluated at {target} by more than one owner; exactly one owner may",
            rule_ids.iter().copied().collect::<Vec<_>>().join(", ")
        )),
    }
}

fn applications_for_owner(
    source: &str,
    fragment: &CertifiedFragment,
    owner: &CertifiedOwner,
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

    /// An owner as the reviewed decisions spell it.
    fn owner(rule_id: &str, disposition: &str, targets: &[&str]) -> Value {
        json!({ "rule_id": rule_id, "binding": "every_keyword", "disposition": disposition, "targets": targets })
    }

    /// An owner as the certified plan spells it: no binding, no exclusions.
    fn planned(rule_id: &str, disposition: &str, targets: &[&str]) -> Value {
        json!({ "rule_id": rule_id, "disposition": disposition, "targets": targets })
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
                planned("E3603", "schema_evaluated", &[QUEUE_PROPERTIES, QUEUE_REDRIVE_POLICY]),
                planned("W3604", "not_enforced", &[QUEUE_TAG_KEYS]),
            ],
            vec![planned("E3605", "dedicated_rule", &[TOPIC_PROPERTIES])],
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
        let mut plan = plan(vec![planned("E3603", "schema_evaluated", &[QUEUE_PROPERTIES])], vec![]);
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
        let plan = plan(vec![planned("E3603", "schema_evaluated", &[QUEUE_PROPERTIES])], vec![]);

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
        let plan = plan(vec![planned("E3603", "schema_evaluated", &["Resources/AWS::Test::Queue/Metadata"])], vec![]);

        let error = derive(&extensions(), &plan).expect_err("an unparseable target must fail");

        assert_eq!(
            error,
            format!(
                "{QUEUE_FRAGMENT} (owner E3603) names the target Resources/AWS::Test::Queue/Metadata, which does not \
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
        let mut plan = plan(vec![planned("E3603", "schema_evaluated", &[QUEUE_PROPERTIES])], vec![]);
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
            vec![planned("E3603", "schema_evaluated", &[QUEUE_PROPERTIES])],
            vec![planned("E3605", "dedicated_rule", &[TOPIC_PROPERTIES])],
        );

        let derived = derive(&extensions, &plan).expect("an unreferenced float must not break the build");

        assert_eq!(derived.extension_applications.len(), 1);
        assert_eq!(derived.extension_applications[0].owner, "E3603");
    }

    #[test]
    fn join_rejects_a_non_integer_number_in_the_fragment_an_evaluated_owner_references() {
        let fractional = json!({ "properties": { "Delay": { "maximum": 0.5 } } });
        let extensions = json!({ "Aws::Test::Queue": [queue_fragment()], "Aws::Test::Topic": [fractional] });
        let plan = plan(vec![], vec![planned("E3605", "schema_evaluated", &[TOPIC_PROPERTIES])]);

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
        let no_target = plan(vec![planned("E3603", "schema_evaluated", &[])], vec![]);
        let repeated = plan(vec![planned("E3603", "schema_evaluated", &[QUEUE_PROPERTIES, QUEUE_PROPERTIES])], vec![]);

        assert_eq!(
            derive(&extensions(), &no_target).expect_err("an owner without targets emits nothing"),
            format!(
                "{QUEUE_FRAGMENT} (owner E3603) binds no target; a schema_evaluated owner must bind at least one \
                 target or become not_enforced"
            )
        );
        assert_eq!(
            derive(&extensions(), &repeated).expect_err("a repeated target would emit duplicate records"),
            format!("{QUEUE_FRAGMENT} (owner E3603) names the target {QUEUE_PROPERTIES} more than once")
        );
    }

    #[test]
    fn join_rejects_two_owners_evaluating_one_fragment_at_one_target() {
        let two_evaluators = plan(
            vec![
                planned("E3603", "schema_evaluated", &[QUEUE_PROPERTIES]),
                planned("E3606", "dedicated_rule", &[QUEUE_PROPERTIES, QUEUE_TAG_KEYS]),
            ],
            vec![],
        );
        let one_not_enforced = plan(
            vec![
                planned("E3603", "schema_evaluated", &[QUEUE_PROPERTIES]),
                planned("W3604", "not_enforced", &[QUEUE_PROPERTIES]),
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
    fn join_rejects_a_plan_whose_shape_the_gate_cannot_have_written() {
        let mut excluded = planned("E3603", "schema_evaluated", &[QUEUE_PROPERTIES]);
        excluded["excluded_targets"] = json!([]);
        let unknown_key = plan(vec![excluded], vec![]);
        let unknown_disposition = plan(vec![planned("E3603", "evaluated", &[QUEUE_PROPERTIES])], vec![]);
        let decisions_shape = decisions(vec![owner("E3603", "schema_evaluated", &[QUEUE_PROPERTIES])], vec![]);

        for (plan, expected) in [
            (unknown_key, "unknown field `excluded_targets`"),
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
            vec![planned("E3603", "schema_evaluated", &[QUEUE_REDRIVE_POLICY, QUEUE_PROPERTIES])],
            vec![planned("E3605", "schema_evaluated", &[TOPIC_PROPERTIES])],
        );
        let mut reversed_plan = plan.clone();
        reversed_plan["extension_ownership"][QUEUE_FRAGMENT]["owners"][0]["targets"] =
            json!([QUEUE_PROPERTIES, QUEUE_REDRIVE_POLICY]);
        let reversed_extensions =
            json!({ "Aws::Test::Topic": [topic_fragment()], "Aws::Test::Queue": [queue_fragment()] });

        let derived = derive(&extensions(), &plan).expect("joins");
        let first = serialized(&derived);
        let second = serialized(&derive(&extensions(), &plan).expect("joins again"));
        let reordered = serialized(&derive(&reversed_extensions, &reversed_plan).expect("joins"));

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
        let mut unenforced = owner("W3604", "not_enforced", &[QUEUE_TAG_KEYS]);
        unenforced["reason"] = json!("nothing reads tag keys yet");
        let decisions =
            decisions(vec![unenforced, excluded], vec![owner("E3605", "dedicated_rule", &[TOPIC_PROPERTIES])]);
        let mut unenforced_plan = planned("W3604", "not_enforced", &[QUEUE_TAG_KEYS]);
        unenforced_plan["reason"] = json!("nothing reads tag keys yet");
        let plan = plan(
            vec![planned("E3603", "schema_evaluated", &[QUEUE_PROPERTIES, QUEUE_REDRIVE_POLICY]), unenforced_plan],
            vec![planned("E3605", "dedicated_rule", &[TOPIC_PROPERTIES])],
        );

        assert_eq!(verify_decisions_match_certified_plan(&decisions, &plan), Ok(()));
    }

    #[test]
    fn an_edited_decision_is_reported_against_the_certified_plan() {
        let certified = plan(
            vec![planned("E3603", "schema_evaluated", &[QUEUE_PROPERTIES])],
            vec![planned("E3605", "dedicated_rule", &[TOPIC_PROPERTIES])],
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

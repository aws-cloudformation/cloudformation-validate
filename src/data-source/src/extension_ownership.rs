//! Path-scoped ownership of the cfn-lint schema extension fragments.
//!
//! cfn-lint applies every extension fragment through a rule: the rule id names
//! the finding, and the rule's keywords name the template locations whose
//! value the fragment validates. The extractor records those facts per
//! fragment in the upstream owner inventory. Each recorded owner needs a
//! reviewed decision in `handwritten/extension_ownership_decisions.json` that
//! says how this project owns the check - a hand-written rule, a data table
//! hand-written rules read, schema evaluation of the fragment, or a gap with
//! its reason - and at exactly which of the owner's keywords.
//!
//! The gate compares the two and fails when anything is unbound (a fragment,
//! owner, or keyword without a decision), unsupported (a decision the pipeline
//! cannot represent), stale (a decision that no longer matches what cfn-lint
//! ships), or multiply owned (two owners evaluating one fragment at the same
//! target). A passing gate writes the resolved plan to
//! `generated/data/extension_ownership.json`, keyed by fragment and sorted, so
//! ownership changes are reviewable in the generated diff. Owners keep
//! cfn-lint's own E, W, or I rule ids: a fragment states a resource or
//! semantic check, never a provider-schema contract that would justify a
//! Fatal id.

use crate::SyncStats;
use crate::cfnlint_tables::EXTENSION_OWNERS_NAME;
use crate::compiled_schema::keywords;
use crate::extension_grammar::{compile_fragment, escape_json_pointer_token, segment_text};
use crate::extensions::{ExtensionFragmentKind, SyncedExtensionFragment, SyncedExtensionFragments};
use crate::process::{follow_local_schema_refs, read_raw_schemas};
use crate::rule_data::{PathSegment, ResourcePropertyPath};
use anyhow::{bail, ensure};
use log::info;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::fs;
use std::path::Path;

/// File stem of the reviewed ownership decisions in the handwritten directory.
pub const OWNERSHIP_DECISIONS_NAME: &str = "extension_ownership_decisions";

/// File stem of the resolved plan the gate writes into the generated data
/// directory.
pub const EXTENSION_OWNERSHIP_NAME: &str = "extension_ownership";

const SHA256_HEX_LENGTH: usize = 64;

/// cfn-lint rule ids carry an Error, Warning, or Informational prefix; it has no
/// Fatal severity.
const CFN_LINT_SEVERITY_PREFIXES: [char; 3] = ['E', 'W', 'I'];

const RULE_NUMBER_DIGITS: usize = 4;

/// How an owning rule decides where its fragment applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum FragmentBinding {
    /// The rule names the fragment through its JSON-schema base, which
    /// validates every keyword of the rule against it.
    EveryKeyword,
    /// The rule loads the fragment itself, and its own code selects the
    /// keywords the fragment applies to.
    RuleSelected,
}

impl FragmentBinding {
    fn describe(self) -> &'static str {
        match self {
            FragmentBinding::EveryKeyword => "applies the fragment at every one of its keywords",
            FragmentBinding::RuleSelected => "selects in its own code which of its keywords the fragment applies to",
        }
    }
}

/// How this project owns the check a fragment states at a decision's targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Disposition {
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

impl Disposition {
    fn evaluates(self) -> bool {
        !matches!(self, Disposition::NotEnforced)
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnerInventoryDocument {
    cfnlint_extension_owners: BTreeMap<String, ExtractedFragment>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExtractedFragment {
    sha256: String,
    owners: Vec<ExtractedOwner>,
}

impl ExtractedFragment {
    fn owner(&self, rule_id: &str) -> Option<&ExtractedOwner> {
        self.owners.iter().find(|owner| owner.rule_id == rule_id)
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExtractedOwner {
    rule_id: String,
    binding: FragmentBinding,
    keywords: Vec<String>,
}

/// What the extractor recorded about every extension fragment in the cfn-lint
/// checkout, keyed by the fragment's `<directory>/<file>.json` path.
struct ExtensionOwnerInventory {
    fragments: BTreeMap<String, ExtractedFragment>,
}

impl ExtensionOwnerInventory {
    fn read(path: &Path) -> anyhow::Result<Self> {
        read_document(path, Self::from_json)
    }

    fn from_json(contents: &str) -> anyhow::Result<Self> {
        let document: OwnerInventoryDocument = serde_json::from_str(contents)?;
        ensure!(!document.cfnlint_extension_owners.is_empty(), "cfnlint_extension_owners must not be empty");
        for (source, fragment) in &document.cfnlint_extension_owners {
            validate_fragment_source(source)?;
            validate_digest(source, &fragment.sha256)?;
            let mut rule_ids = BTreeSet::new();
            for owner in &fragment.owners {
                validate_rule_id(source, &owner.rule_id)?;
                ensure!(rule_ids.insert(owner.rule_id.as_str()), "{source}: rule {} is recorded twice", owner.rule_id);
                validate_target_list(source, &owner.rule_id, &owner.keywords)?;
            }
        }
        Ok(Self { fragments: document.cfnlint_extension_owners })
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnershipDecisionsDocument {
    extension_ownership_decisions: Vec<FragmentDecision>,
}

/// The reviewed ownership of one fragment. `sha256` pins the fragment content
/// the review saw.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FragmentDecision {
    fragment: String,
    sha256: String,
    owners: Vec<OwnerDecision>,
}

impl FragmentDecision {
    fn owner(&self, rule_id: &str) -> Option<&OwnerDecision> {
        self.owners.iter().find(|owner| owner.rule_id == rule_id)
    }

    fn validate(&self) -> anyhow::Result<()> {
        validate_fragment_source(&self.fragment)?;
        validate_digest(&self.fragment, &self.sha256)?;
        ensure!(!self.owners.is_empty(), "{}: a decision must name at least one owner", self.fragment);
        let mut rule_ids = BTreeSet::new();
        for owner in &self.owners {
            validate_rule_id(&self.fragment, &owner.rule_id)?;
            ensure!(
                rule_ids.insert(owner.rule_id.as_str()),
                "{}: rule {} is decided twice",
                self.fragment,
                owner.rule_id
            );
            owner.validate(&self.fragment)?;
        }
        Ok(())
    }
}

/// The reviewed decision for one owning rule. `targets` are the keywords the
/// disposition holds at; `excluded_targets` are keywords the fragment
/// deliberately does not apply to in this project. Together they must name
/// every keyword of the rule, so a keyword cfn-lint adds is never bound
/// silently.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnerDecision {
    rule_id: String,
    binding: FragmentBinding,
    disposition: Disposition,
    #[serde(default)]
    reason: Option<String>,
    targets: Vec<String>,
    #[serde(default)]
    excluded_targets: Vec<ExcludedTarget>,
}

impl OwnerDecision {
    fn validate(&self, fragment: &str) -> anyhow::Result<()> {
        validate_target_list(fragment, &self.rule_id, &self.targets)?;
        validate_reason(fragment, &self.rule_id, self.disposition, self.reason.as_deref())?;
        let mut stated: BTreeSet<&str> = self.targets.iter().map(String::as_str).collect();
        for excluded in &self.excluded_targets {
            ensure!(
                !excluded.reason.trim().is_empty(),
                "{fragment}: rule {} excludes {} without a reason",
                self.rule_id,
                excluded.target
            );
            ensure!(
                stated.insert(excluded.target.as_str()),
                "{fragment}: rule {} states the target {} more than once",
                self.rule_id,
                excluded.target
            );
        }
        Ok(())
    }

    fn stated_targets(&self) -> BTreeSet<&str> {
        self.targets
            .iter()
            .map(String::as_str)
            .chain(self.excluded_targets.iter().map(|excluded| excluded.target.as_str()))
            .collect()
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExcludedTarget {
    target: String,
    reason: String,
}

/// The reviewed ownership decisions, keyed by fragment.
struct OwnershipDecisions {
    fragments: BTreeMap<String, FragmentDecision>,
}

impl OwnershipDecisions {
    fn read(path: &Path) -> anyhow::Result<Self> {
        read_document(path, Self::from_json)
    }

    fn from_json(contents: &str) -> anyhow::Result<Self> {
        let document: OwnershipDecisionsDocument = serde_json::from_str(contents)?;
        ensure!(!document.extension_ownership_decisions.is_empty(), "extension_ownership_decisions must not be empty");
        let mut fragments = BTreeMap::new();
        for decision in document.extension_ownership_decisions {
            decision.validate()?;
            if let Some(duplicate) = fragments.insert(decision.fragment.clone(), decision) {
                bail!("{} is decided twice", duplicate.fragment);
            }
        }
        Ok(Self { fragments })
    }
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnershipPlanDocument {
    extension_ownership: BTreeMap<String, PlannedFragment>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PlannedFragment {
    sha256: String,
    owners: Vec<PlannedOwner>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PlannedOwner {
    rule_id: String,
    disposition: Disposition,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
    targets: Vec<String>,
}

impl From<&OwnerDecision> for PlannedOwner {
    fn from(decision: &OwnerDecision) -> Self {
        let targets: BTreeSet<&str> = decision.targets.iter().map(String::as_str).collect();
        PlannedOwner {
            rule_id: decision.rule_id.clone(),
            disposition: decision.disposition,
            reason: decision.reason.clone(),
            targets: targets.into_iter().map(String::from).collect(),
        }
    }
}

/// The resolved ownership the gate certified: for every fragment, the content
/// digest and each owner's rule id, disposition, and bound targets. Fragments
/// are keyed and owners and targets sorted, so the serialized plan is
/// identical for identical inputs.
#[derive(Debug, PartialEq)]
pub(crate) struct ExtensionOwnershipPlan {
    fragments: BTreeMap<String, PlannedFragment>,
}

impl ExtensionOwnershipPlan {
    /// Reads a plan and checks every invariant the gate guarantees, so a
    /// hand-edited or truncated artifact is rejected.
    pub(crate) fn read(path: &Path) -> anyhow::Result<Self> {
        read_document(path, Self::from_json)
    }

    fn from_json(contents: &str) -> anyhow::Result<Self> {
        let document: OwnershipPlanDocument = serde_json::from_str(contents)?;
        let plan = Self { fragments: document.extension_ownership };
        plan.validate()?;
        Ok(plan)
    }

    fn validate(&self) -> anyhow::Result<()> {
        ensure!(!self.fragments.is_empty(), "extension_ownership must not be empty");
        for (source, fragment) in &self.fragments {
            validate_fragment_source(source)?;
            validate_digest(source, &fragment.sha256)?;
            ensure!(!fragment.owners.is_empty(), "{source}: a planned fragment must name at least one owner");
            ensure!(
                fragment.owners.windows(2).all(|pair| pair[0].rule_id < pair[1].rule_id),
                "{source}: owners must be sorted by rule id without repeats"
            );
            let mut evaluators: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
            for owner in &fragment.owners {
                validate_rule_id(source, &owner.rule_id)?;
                validate_reason(source, &owner.rule_id, owner.disposition, owner.reason.as_deref())?;
                ensure!(!owner.targets.is_empty(), "{source}: rule {} must bind at least one target", owner.rule_id);
                ensure!(
                    owner.targets.windows(2).all(|pair| pair[0] < pair[1]),
                    "{source}: the targets of rule {} must be sorted without repeats",
                    owner.rule_id
                );
                for target in &owner.targets {
                    ResourcePropertyPath::parse_including_properties_root(target)
                        .map_err(|error| anyhow::anyhow!("{source}: rule {}: {error}", owner.rule_id))?;
                    if owner.disposition.evaluates() {
                        evaluators.entry(target.as_str()).or_default().push(owner.rule_id.as_str());
                    }
                }
            }
            if let Some((target, rule_ids)) = evaluators.iter().find(|(_, rule_ids)| rule_ids.len() > 1) {
                bail!("{source}: {} all evaluate the fragment at {target}", rule_ids.join(", "));
            }
        }
        Ok(())
    }

    fn write(&self, path: &Path) -> anyhow::Result<()> {
        let mut contents = self.to_json()?;
        contents.push('\n');
        fs::write(path, contents).map_err(|error| anyhow::anyhow!("failed to write {}: {error}", path.display()))
    }

    fn to_json(&self) -> anyhow::Result<String> {
        let document = OwnershipPlanDocument { extension_ownership: self.fragments.clone() };
        Ok(serde_json::to_string_pretty(&document)?)
    }
}

/// A reason the ownership gate refuses the decisions, grouped by the four ways
/// ownership can be wrong.
#[derive(Debug, Clone, PartialEq, Eq)]
enum OwnershipViolation {
    UninventoriedFragment { fragment: String },
    UnownedFragment { fragment: String },
    UnboundOwner { fragment: String, rule_id: String },
    UnboundTarget { fragment: String, rule_id: String, target: String, binding: FragmentBinding },
    UnsyncedFragment { fragment: String },
    UnsupportedFragment { fragment: String, rule_id: String, detail: String },
    UnsupportedTarget { fragment: String, rule_id: String, target: String, detail: String },
    StaleFragment { fragment: String },
    StaleDigest { fragment: String, reviewed: String, extracted: String },
    StaleOwner { fragment: String, rule_id: String },
    StaleBinding { fragment: String, rule_id: String, reviewed: FragmentBinding, extracted: FragmentBinding },
    StaleTarget { fragment: String, rule_id: String, target: String },
    MultiplyOwned { fragment: String, target: String, rule_ids: Vec<String> },
}

impl fmt::Display for OwnershipViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OwnershipViolation::UninventoriedFragment { fragment } => write!(
                f,
                "unbound: {fragment} is synced but the extracted owner inventory does not list it, so no owner \
                 can be decided"
            ),
            OwnershipViolation::UnownedFragment { fragment } => write!(
                f,
                "unbound: no cfn-lint rule loads {fragment}, so nothing states where it applies or which rule \
                 reports it"
            ),
            OwnershipViolation::UnboundOwner { fragment, rule_id } => write!(
                f,
                "unbound: {rule_id} loads {fragment} but no decision covers that owner; add one to \
                 {OWNERSHIP_DECISIONS_NAME}.json"
            ),
            OwnershipViolation::UnboundTarget { fragment, rule_id, target, binding } => write!(
                f,
                "unbound: {rule_id} {} and lists {target} for {fragment}, but its decision neither binds nor \
                 excludes that target",
                binding.describe()
            ),
            OwnershipViolation::UnsyncedFragment { fragment } => write!(
                f,
                "unsupported: the owner inventory lists {fragment}, which the extension sync did not read, so \
                 its decisions cannot be checked against the synced content"
            ),
            OwnershipViolation::UnsupportedFragment { fragment, rule_id, detail } => {
                write!(f, "unsupported: the decision for {rule_id} on {fragment} cannot be represented: {detail}")
            }
            OwnershipViolation::UnsupportedTarget { fragment, rule_id, target, detail } => {
                write!(f, "unsupported: {rule_id} cannot bind {fragment} at {target}: {detail}")
            }
            OwnershipViolation::StaleFragment { fragment } => {
                write!(f, "stale: a decision covers {fragment}, which cfn-lint no longer ships")
            }
            OwnershipViolation::StaleDigest { fragment, reviewed, extracted } => write!(
                f,
                "stale: {fragment} changed since its review (reviewed sha256 {reviewed}, cfn-lint now ships \
                 {extracted}); review the decision again and record the new sha256"
            ),
            OwnershipViolation::StaleOwner { fragment, rule_id } => {
                write!(f, "stale: the decision for {fragment} names {rule_id}, which no longer loads it")
            }
            OwnershipViolation::StaleBinding { fragment, rule_id, reviewed, extracted } => write!(
                f,
                "stale: {rule_id} now {} for {fragment}, but its decision was reviewed for a rule that {}",
                extracted.describe(),
                reviewed.describe()
            ),
            OwnershipViolation::StaleTarget { fragment, rule_id, target } => write!(
                f,
                "stale: the decision for {rule_id} on {fragment} names {target}, which is not one of the rule's \
                 keywords"
            ),
            OwnershipViolation::MultiplyOwned { fragment, target, rule_ids } => write!(
                f,
                "multiply owned: {} would each evaluate {fragment} at {target}; exactly one owner may",
                rule_ids.join(", ")
            ),
        }
    }
}

/// Everything the ownership gate compares: what cfn-lint ships, what was
/// reviewed, what the extension sync read, and the provider schemas the
/// targets must exist in.
struct ExtensionOwnershipGate<'a> {
    inventory: &'a ExtensionOwnerInventory,
    decisions: &'a OwnershipDecisions,
    synced_fragments: &'a SyncedExtensionFragments,
    provider_schemas: &'a HashMap<String, serde_json::Value>,
}

/// One fragment as extracted, synced, and reviewed.
struct FragmentReview<'a> {
    source: &'a str,
    extracted: &'a ExtractedFragment,
    synced: &'a SyncedExtensionFragment,
    decision: &'a FragmentDecision,
}

impl ExtensionOwnershipGate<'_> {
    /// The certified plan, or every violation the decisions contain so a
    /// review can resolve them in one pass.
    fn resolve(&self) -> Result<ExtensionOwnershipPlan, Vec<OwnershipViolation>> {
        let mut violations: Vec<OwnershipViolation> = self
            .synced_fragments
            .keys()
            .filter(|source| !self.inventory.fragments.contains_key(*source))
            .map(|source| OwnershipViolation::UninventoriedFragment { fragment: source.clone() })
            .collect();
        let mut planned = BTreeMap::new();
        for (source, extracted) in &self.inventory.fragments {
            let Some(synced) = self.synced_fragments.get(source) else {
                violations.push(OwnershipViolation::UnsyncedFragment { fragment: source.clone() });
                continue;
            };
            if extracted.owners.is_empty() {
                violations.push(OwnershipViolation::UnownedFragment { fragment: source.clone() });
            }
            let Some(decision) = self.decisions.fragments.get(source) else {
                violations.extend(extracted.owners.iter().map(|owner| OwnershipViolation::UnboundOwner {
                    fragment: source.clone(),
                    rule_id: owner.rule_id.clone(),
                }));
                continue;
            };
            let review = FragmentReview { source, extracted, synced, decision };
            planned.insert(source.clone(), self.review_fragment(&review, &mut violations));
        }
        violations.extend(
            self.decisions
                .fragments
                .keys()
                .filter(|source| !self.inventory.fragments.contains_key(*source))
                .map(|source| OwnershipViolation::StaleFragment { fragment: source.clone() }),
        );
        if violations.is_empty() { Ok(ExtensionOwnershipPlan { fragments: planned }) } else { Err(violations) }
    }

    fn review_fragment(&self, review: &FragmentReview, violations: &mut Vec<OwnershipViolation>) -> PlannedFragment {
        let FragmentReview { source, extracted, decision, .. } = *review;
        if decision.sha256 != extracted.sha256 {
            violations.push(OwnershipViolation::StaleDigest {
                fragment: source.to_string(),
                reviewed: decision.sha256.clone(),
                extracted: extracted.sha256.clone(),
            });
        }
        for extracted_owner in &extracted.owners {
            match decision.owner(&extracted_owner.rule_id) {
                Some(owner_decision) => self.review_owner(review, extracted_owner, owner_decision, violations),
                None => violations.push(OwnershipViolation::UnboundOwner {
                    fragment: source.to_string(),
                    rule_id: extracted_owner.rule_id.clone(),
                }),
            }
        }
        let mut evaluators: BTreeMap<&str, Vec<String>> = BTreeMap::new();
        for owner_decision in &decision.owners {
            if extracted.owner(&owner_decision.rule_id).is_none() {
                violations.push(OwnershipViolation::StaleOwner {
                    fragment: source.to_string(),
                    rule_id: owner_decision.rule_id.clone(),
                });
            }
            if owner_decision.disposition.evaluates() {
                for target in &owner_decision.targets {
                    evaluators.entry(target.as_str()).or_default().push(owner_decision.rule_id.clone());
                }
            }
        }
        violations.extend(evaluators.into_iter().filter(|(_, rule_ids)| rule_ids.len() > 1).map(
            |(target, rule_ids)| OwnershipViolation::MultiplyOwned {
                fragment: source.to_string(),
                target: target.to_string(),
                rule_ids,
            },
        ));
        let mut owners: Vec<PlannedOwner> = decision.owners.iter().map(PlannedOwner::from).collect();
        owners.sort_by(|left, right| left.rule_id.cmp(&right.rule_id));
        PlannedFragment { sha256: extracted.sha256.clone(), owners }
    }

    fn review_owner(
        &self,
        review: &FragmentReview,
        extracted: &ExtractedOwner,
        decision: &OwnerDecision,
        violations: &mut Vec<OwnershipViolation>,
    ) {
        let source = review.source;
        let rule_id = &extracted.rule_id;
        if decision.binding != extracted.binding {
            violations.push(OwnershipViolation::StaleBinding {
                fragment: source.to_string(),
                rule_id: rule_id.clone(),
                reviewed: decision.binding,
                extracted: extracted.binding,
            });
        }
        let rule_keywords: BTreeSet<&str> = extracted.keywords.iter().map(String::as_str).collect();
        let stated = decision.stated_targets();
        violations.extend(rule_keywords.difference(&stated).map(|target| OwnershipViolation::UnboundTarget {
            fragment: source.to_string(),
            rule_id: rule_id.clone(),
            target: target.to_string(),
            binding: extracted.binding,
        }));
        violations.extend(stated.difference(&rule_keywords).map(|target| OwnershipViolation::StaleTarget {
            fragment: source.to_string(),
            rule_id: rule_id.clone(),
            target: target.to_string(),
        }));

        let mut bound_paths = Vec::new();
        for target in decision.targets.iter().filter(|target| rule_keywords.contains(target.as_str())) {
            match ResourcePropertyPath::parse_including_properties_root(target) {
                Ok(path) => bound_paths.push((target, path)),
                Err(detail) => violations.push(OwnershipViolation::UnsupportedTarget {
                    fragment: source.to_string(),
                    rule_id: rule_id.clone(),
                    target: target.clone(),
                    detail,
                }),
            }
        }

        let unsupported_fragment = |detail: String| OwnershipViolation::UnsupportedFragment {
            fragment: source.to_string(),
            rule_id: rule_id.clone(),
            detail,
        };
        match (decision.disposition, review.synced.kind) {
            (Disposition::DataDocument, ExtensionFragmentKind::SchemaFragment) => {
                violations.push(unsupported_fragment(
                    "it is reviewed as a data document, but the extension sync compiles it as a schema fragment"
                        .to_string(),
                ))
            }
            (Disposition::DataDocument, ExtensionFragmentKind::DataDocument) => {}
            (_, ExtensionFragmentKind::DataDocument) => violations.push(unsupported_fragment(
                "the extension sync extracts it as a data document, which only a data_document decision can own"
                    .to_string(),
            )),
            (_, ExtensionFragmentKind::SchemaFragment) => {}
        }
        if decision.disposition != Disposition::SchemaEvaluated {
            return;
        }
        if let Err(error) = compile_fragment(&review.synced.content) {
            violations.push(unsupported_fragment(error.to_string()));
        }
        for (target, path) in bound_paths {
            let detail = match self.provider_schemas.get(&path.resource_type) {
                Some(provider_schema) => unresolved_target_detail(provider_schema, &path),
                None => Some(format!("no provider schema describes {}", path.resource_type)),
            };
            if let Some(detail) = detail {
                violations.push(OwnershipViolation::UnsupportedTarget {
                    fragment: source.to_string(),
                    rule_id: rule_id.clone(),
                    target: target.clone(),
                    detail,
                });
            }
        }
    }
}

/// Why `provider_schema` does not describe the value `target` names, or `None`
/// when every hop resolves. A literal hop must be a declared property and a
/// wildcard hop an array item or map value, the same instance locations cfn-lint
/// spells with `*`.
fn unresolved_target_detail(provider_schema: &serde_json::Value, target: &ResourcePropertyPath) -> Option<String> {
    let Some((properties_object, nested_segments)) = target.segments.split_first() else {
        return Some("the target names no location".to_string());
    };
    let mut described = vec![segment_text(properties_object)];
    let mut locations: BTreeSet<String> = BTreeSet::from([String::new()]);
    for segment in nested_segments {
        described.push(segment_text(segment));
        locations = locations
            .iter()
            .flat_map(|location| schema_alternatives(provider_schema, location))
            .flat_map(|location| segment_locations(provider_schema, &location, segment))
            .collect();
        if locations.is_empty() {
            return Some(format!(
                "the {} provider schema does not describe {}",
                target.resource_type,
                described.join("/")
            ));
        }
    }
    let resolves = locations.iter().any(|location| follow_local_schema_refs(provider_schema, location).is_some());
    (!resolves).then(|| {
        format!("{} ends at a '$ref' the {} provider schema cannot resolve", described.join("/"), target.resource_type)
    })
}

/// The schemas that describe the value at `pointer`: where its `$ref` chain
/// ends and, recursively, each `allOf`/`anyOf`/`oneOf` branch of those, since
/// provider schemas sometimes declare a property only inside a branch.
fn schema_alternatives(provider_schema: &serde_json::Value, pointer: &str) -> Vec<String> {
    let mut alternatives = Vec::new();
    let mut visited = BTreeSet::new();
    let mut pending = vec![pointer.to_string()];
    while let Some(candidate) = pending.pop() {
        let Some(resolved) = follow_local_schema_refs(provider_schema, &candidate) else {
            continue;
        };
        if !visited.insert(resolved.clone()) {
            continue;
        }
        for keyword in keywords::COMPOSITION {
            if let Some(branches) =
                provider_schema.pointer(&resolved).and_then(|node| node.get(*keyword)).and_then(|v| v.as_array())
            {
                pending.extend((0..branches.len()).map(|index| format!("{resolved}/{keyword}/{index}")));
            }
        }
        alternatives.push(resolved);
    }
    alternatives
}

fn segment_locations(provider_schema: &serde_json::Value, pointer: &str, segment: &PathSegment) -> Vec<String> {
    let Some(node) = provider_schema.pointer(pointer) else {
        return Vec::new();
    };
    match segment {
        PathSegment::Literal(name) => {
            let property = format!("{pointer}/{}/{}", keywords::PROPERTIES, escape_json_pointer_token(name));
            provider_schema.pointer(&property).map(|_| property).into_iter().collect()
        }
        PathSegment::Wildcard => {
            let mut values = Vec::new();
            if node.get(keywords::ITEMS).is_some_and(serde_json::Value::is_object) {
                values.push(format!("{pointer}/{}", keywords::ITEMS));
            }
            if let Some(patterns) = node.get(keywords::PATTERN_PROPERTIES).and_then(|v| v.as_object()) {
                values.extend(patterns.keys().map(|pattern| {
                    format!("{pointer}/{}/{}", keywords::PATTERN_PROPERTIES, escape_json_pointer_token(pattern))
                }));
            }
            if node.get(keywords::ADDITIONAL_PROPERTIES).is_some_and(serde_json::Value::is_object) {
                values.push(format!("{pointer}/{}", keywords::ADDITIONAL_PROPERTIES));
            }
            values
        }
    }
}

/// Reads and parses one of the gate's JSON documents, naming the file in every
/// error.
fn read_document<T>(path: &Path, parse: fn(&str) -> anyhow::Result<T>) -> anyhow::Result<T> {
    let contents =
        fs::read_to_string(path).map_err(|error| anyhow::anyhow!("failed to read {}: {error}", path.display()))?;
    parse(&contents).map_err(|error| anyhow::anyhow!("invalid {}: {error}", path.display()))
}

fn validate_fragment_source(source: &str) -> anyhow::Result<()> {
    let segments: Vec<&str> = source.split('/').collect();
    let is_directory_and_file = match segments.as_slice() {
        [directory, file] => !directory.is_empty() && !matches!(*directory, "." | "..") && file.len() > ".json".len(),
        _ => false,
    };
    ensure!(
        is_directory_and_file && source.ends_with(".json") && !source.contains('\\'),
        "fragment path '{source}' must name <directory>/<file>.json below the extensions directory"
    );
    Ok(())
}

fn validate_digest(source: &str, digest: &str) -> anyhow::Result<()> {
    ensure!(
        digest.len() == SHA256_HEX_LENGTH && digest.chars().all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c)),
        "{source}: sha256 must be {SHA256_HEX_LENGTH} lowercase hexadecimal characters, found '{digest}'"
    );
    Ok(())
}

fn validate_rule_id(source: &str, rule_id: &str) -> anyhow::Result<()> {
    let mut characters = rule_id.chars();
    let has_cfn_lint_prefix = characters.next().is_some_and(|prefix| CFN_LINT_SEVERITY_PREFIXES.contains(&prefix));
    let number: Vec<char> = characters.collect();
    ensure!(
        has_cfn_lint_prefix && number.len() == RULE_NUMBER_DIGITS && number.iter().all(char::is_ascii_digit),
        "{source}: '{rule_id}' is not a cfn-lint rule id; owners keep cfn-lint's E, W, or I id, never a Fatal one"
    );
    Ok(())
}

fn validate_target_list(source: &str, rule_id: &str, targets: &[String]) -> anyhow::Result<()> {
    ensure!(!targets.is_empty(), "{source}: rule {rule_id} must name at least one target");
    let mut unique = BTreeSet::new();
    for target in targets {
        ensure!(!target.trim().is_empty(), "{source}: rule {rule_id} names a blank target");
        ensure!(unique.insert(target.as_str()), "{source}: rule {rule_id} names the target {target} more than once");
    }
    Ok(())
}

fn validate_reason(source: &str, rule_id: &str, disposition: Disposition, reason: Option<&str>) -> anyhow::Result<()> {
    match (disposition, reason) {
        (Disposition::NotEnforced, Some(reason)) if !reason.trim().is_empty() => Ok(()),
        (Disposition::NotEnforced, _) => bail!("{source}: rule {rule_id} is not_enforced, which needs a reason"),
        (_, Some(_)) => bail!("{source}: only a not_enforced decision states a reason, but rule {rule_id} does"),
        (_, None) => Ok(()),
    }
}

/// Checks the extracted ownership of every synced extension fragment against
/// the reviewed decisions. When the gate passes it writes the resolved plan;
/// otherwise every violation is returned as an error in the stats.
pub fn sync_extension_ownership(
    upstream_dir: &Path,
    handwritten_dir: &Path,
    generated_data_dir: &Path,
    synced_fragments: &SyncedExtensionFragments,
) -> anyhow::Result<SyncStats> {
    let mut stats = SyncStats::default();
    let inventory = ExtensionOwnerInventory::read(&upstream_dir.join(format!("{EXTENSION_OWNERS_NAME}.json")))?;
    let decisions = OwnershipDecisions::read(&handwritten_dir.join(format!("{OWNERSHIP_DECISIONS_NAME}.json")))?;
    let provider_schemas = read_raw_schemas(upstream_dir)?;
    let gate = ExtensionOwnershipGate {
        inventory: &inventory,
        decisions: &decisions,
        synced_fragments,
        provider_schemas: &provider_schemas,
    };
    match gate.resolve() {
        Ok(plan) => {
            let plan_path = generated_data_dir.join(format!("{EXTENSION_OWNERSHIP_NAME}.json"));
            plan.write(&plan_path)?;
            stats.files_written += 1;
            info!("Resolved the ownership of {} extension fragments -> {}", plan.fragments.len(), plan_path.display());
        }
        Err(violations) => stats.errors.extend(violations.iter().map(OwnershipViolation::to_string)),
    }
    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::extension_grammar::{
        canonical_json, derive_extension_applications, sha256_hex, verify_decisions_match_certified_plan,
    };
    use crate::extensions::is_data_document;
    use serde_json::{Value, json};

    const QUEUE_TYPE: &str = "AWS::Test::Queue";
    const QUEUE_PROPERTIES: &str = "Resources/AWS::Test::Queue/Properties";
    const QUEUE_TAG_KEYS: &str = "Resources/AWS::Test::Queue/Properties/Tags/*/Key";
    const QUEUE_MISSING_PROPERTY: &str = "Resources/AWS::Test::Queue/Properties/DelaySeconds";
    const TOPIC_PROPERTIES: &str = "Resources/AWS::Test::Topic/Properties";
    const INSTANCE_TYPES: &str = "aws_test_queue/instancetype_enum.json";
    const QUEUE_DLQ: &str = "aws_test_queue/queue_dlq.json";
    const REDRIVE_POLICY: &str = "aws_test_queue/redrive_policy.json";
    const TAG_EXCLUSION_REASON: &str = "the rule validates tag keys with its own fragment";
    const TAG_GAP_REASON: &str = "tag-key casing is not yet checked; no dedicated rule exists";

    fn digest(fill: char) -> String {
        std::iter::repeat_n(fill, SHA256_HEX_LENGTH).collect()
    }

    fn queue_schema() -> Value {
        json!({
            "typeName": QUEUE_TYPE,
            "properties": {
                "RedrivePolicy": { "$ref": "#/definitions/RedrivePolicy" },
                "Tags": { "type": "array", "items": { "$ref": "#/definitions/Tag" } },
                "Attributes": { "type": "object", "patternProperties": { "^[A-Za-z/]+$": { "type": "string" } } },
                "Endpoint": { "oneOf": [{ "properties": { "Url": { "type": "string" } } }, { "properties": { "Arn": { "type": "string" } } }] },
                "Broken": { "$ref": "#/definitions/Missing" }
            },
            "definitions": {
                "RedrivePolicy": { "type": "object", "properties": { "maxReceiveCount": { "type": "integer" } } },
                "Tag": { "type": "object", "properties": { "Key": { "type": "string" }, "Value": { "type": "string" } } }
            }
        })
    }

    fn provider_schemas() -> HashMap<String, Value> {
        HashMap::from([(QUEUE_TYPE.to_string(), queue_schema())])
    }

    fn synced_fragments() -> SyncedExtensionFragments {
        SyncedExtensionFragments::from([
            (
                INSTANCE_TYPES.to_string(),
                SyncedExtensionFragment {
                    kind: ExtensionFragmentKind::DataDocument,
                    content: json!({ "us-east-1": { "enum": ["t3.micro"] } }),
                },
            ),
            (
                QUEUE_DLQ.to_string(),
                SyncedExtensionFragment {
                    kind: ExtensionFragmentKind::SchemaFragment,
                    content: json!({ "cfnGather": { "gather": {}, "schema": {} } }),
                },
            ),
            (
                REDRIVE_POLICY.to_string(),
                SyncedExtensionFragment {
                    kind: ExtensionFragmentKind::SchemaFragment,
                    content: json!({
                        "if": { "required": ["RedrivePolicy"] },
                        "then": { "properties": { "RedrivePolicy": { "required": ["maxReceiveCount"] } } }
                    }),
                },
            ),
        ])
    }

    fn inventory_document() -> Value {
        json!({
            "cfnlint_extension_owners": {
                INSTANCE_TYPES: {
                    "sha256": digest('a'),
                    "owners": [{ "rule_id": "E3601", "binding": "every_keyword", "keywords": [QUEUE_PROPERTIES] }]
                },
                QUEUE_DLQ: {
                    "sha256": digest('b'),
                    "owners": [{ "rule_id": "E3602", "binding": "every_keyword", "keywords": [QUEUE_PROPERTIES] }]
                },
                REDRIVE_POLICY: {
                    "sha256": digest('c'),
                    "owners": [
                        { "rule_id": "E3603", "binding": "rule_selected", "keywords": [QUEUE_PROPERTIES, QUEUE_TAG_KEYS] },
                        { "rule_id": "W3604", "binding": "every_keyword", "keywords": [QUEUE_TAG_KEYS] }
                    ]
                }
            }
        })
    }

    fn decisions_document() -> Value {
        json!({
            "extension_ownership_decisions": [
                {
                    "fragment": REDRIVE_POLICY,
                    "sha256": digest('c'),
                    "owners": [
                        {
                            "rule_id": "W3604",
                            "binding": "every_keyword",
                            "disposition": "not_enforced",
                            "reason": TAG_GAP_REASON,
                            "targets": [QUEUE_TAG_KEYS]
                        },
                        {
                            "rule_id": "E3603",
                            "binding": "rule_selected",
                            "disposition": "schema_evaluated",
                            "targets": [QUEUE_PROPERTIES],
                            "excluded_targets": [{ "target": QUEUE_TAG_KEYS, "reason": TAG_EXCLUSION_REASON }]
                        }
                    ]
                },
                {
                    "fragment": INSTANCE_TYPES,
                    "sha256": digest('a'),
                    "owners": [{
                        "rule_id": "E3601",
                        "binding": "every_keyword",
                        "disposition": "data_document",
                        "targets": [QUEUE_PROPERTIES]
                    }]
                },
                {
                    "fragment": QUEUE_DLQ,
                    "sha256": digest('b'),
                    "owners": [{
                        "rule_id": "E3602",
                        "binding": "every_keyword",
                        "disposition": "dedicated_rule",
                        "targets": [QUEUE_PROPERTIES]
                    }]
                }
            ]
        })
    }

    fn inventory(document: &Value) -> ExtensionOwnerInventory {
        ExtensionOwnerInventory::from_json(&document.to_string()).expect("the inventory fixture is well formed")
    }

    fn decisions(document: &Value) -> OwnershipDecisions {
        OwnershipDecisions::from_json(&document.to_string()).expect("the decisions fixture is well formed")
    }

    fn resolve(
        inventory_document: &Value,
        decisions_document: &Value,
        synced_fragments: &SyncedExtensionFragments,
    ) -> Result<ExtensionOwnershipPlan, Vec<OwnershipViolation>> {
        let inventory = inventory(inventory_document);
        let decisions = decisions(decisions_document);
        let provider_schemas = provider_schemas();
        ExtensionOwnershipGate {
            inventory: &inventory,
            decisions: &decisions,
            synced_fragments,
            provider_schemas: &provider_schemas,
        }
        .resolve()
    }

    fn decision_owner<'a>(document: &'a mut Value, fragment: &str, rule_id: &str) -> &'a mut Value {
        document["extension_ownership_decisions"]
            .as_array_mut()
            .and_then(|decisions| decisions.iter_mut().find(|decision| decision["fragment"] == fragment))
            .and_then(|decision| decision["owners"].as_array_mut())
            .and_then(|owners| owners.iter_mut().find(|owner| owner["rule_id"] == rule_id))
            .expect("the fixture decides this owner")
    }

    fn remove_decision(document: &mut Value, fragment: &str) {
        document["extension_ownership_decisions"]
            .as_array_mut()
            .expect("decisions are an array")
            .retain(|decision| decision["fragment"] != fragment);
    }

    fn expected_plan_document() -> Value {
        json!({
            "extension_ownership": {
                INSTANCE_TYPES: {
                    "sha256": digest('a'),
                    "owners": [{ "rule_id": "E3601", "disposition": "data_document", "targets": [QUEUE_PROPERTIES] }]
                },
                QUEUE_DLQ: {
                    "sha256": digest('b'),
                    "owners": [{ "rule_id": "E3602", "disposition": "dedicated_rule", "targets": [QUEUE_PROPERTIES] }]
                },
                REDRIVE_POLICY: {
                    "sha256": digest('c'),
                    "owners": [
                        { "rule_id": "E3603", "disposition": "schema_evaluated", "targets": [QUEUE_PROPERTIES] },
                        {
                            "rule_id": "W3604",
                            "disposition": "not_enforced",
                            "reason": TAG_GAP_REASON,
                            "targets": [QUEUE_TAG_KEYS]
                        }
                    ]
                }
            }
        })
    }

    #[test]
    fn gate_certifies_reviewed_decisions_as_a_sorted_plan() {
        let plan = resolve(&inventory_document(), &decisions_document(), &synced_fragments())
            .expect("every owner and target is decided");

        let serialized = plan.to_json().expect("the plan serializes");
        let written: Value = serde_json::from_str(&serialized).expect("the plan is JSON");
        assert_eq!(written, expected_plan_document());
        assert_eq!(
            ExtensionOwnershipPlan::from_json(&serialized).expect("a certified plan reads back"),
            plan,
            "the written plan must read back unchanged"
        );
        assert_eq!(
            verify_decisions_match_certified_plan(&decisions_document(), &written),
            Ok(()),
            "the build must accept the gate's plan as certifying the decisions it was resolved from"
        );
    }

    #[test]
    fn gate_reports_unbound_fragments_owners_and_targets() {
        let mut inventory_document = inventory_document();
        inventory_document["cfnlint_extension_owners"]["aws_test_queue/unloaded.json"] =
            json!({ "sha256": digest('d'), "owners": [] });
        let mut decisions_document = decisions_document();
        remove_decision(&mut decisions_document, QUEUE_DLQ);
        decision_owner(&mut decisions_document, REDRIVE_POLICY, "E3603")["excluded_targets"] = json!([]);
        let mut synced = synced_fragments();
        for source in ["aws_test_queue/unloaded.json", "aws_test_queue/unlisted.json"] {
            synced.insert(
                source.to_string(),
                SyncedExtensionFragment { kind: ExtensionFragmentKind::SchemaFragment, content: json!({}) },
            );
        }

        let violations =
            resolve(&inventory_document, &decisions_document, &synced).expect_err("unbound ownership must fail");

        assert_eq!(
            violations,
            vec![
                OwnershipViolation::UninventoriedFragment { fragment: "aws_test_queue/unlisted.json".to_string() },
                OwnershipViolation::UnboundOwner { fragment: QUEUE_DLQ.to_string(), rule_id: "E3602".to_string() },
                OwnershipViolation::UnboundTarget {
                    fragment: REDRIVE_POLICY.to_string(),
                    rule_id: "E3603".to_string(),
                    target: QUEUE_TAG_KEYS.to_string(),
                    binding: FragmentBinding::RuleSelected,
                },
                OwnershipViolation::UnownedFragment { fragment: "aws_test_queue/unloaded.json".to_string() },
            ]
        );
    }

    #[test]
    fn gate_reports_decisions_that_no_longer_match_cfn_lint() {
        let mut decisions_document = decisions_document();
        decisions_document["extension_ownership_decisions"][1]["sha256"] = json!(digest('e'));
        decision_owner(&mut decisions_document, QUEUE_DLQ, "E3602")["binding"] = json!("rule_selected");
        decision_owner(&mut decisions_document, QUEUE_DLQ, "E3602")["targets"] =
            json!([QUEUE_PROPERTIES, QUEUE_MISSING_PROPERTY]);
        decisions_document["extension_ownership_decisions"][2]["owners"].as_array_mut().expect("owners").push(json!({
            "rule_id": "E3699",
            "binding": "every_keyword",
            "disposition": "dedicated_rule",
            "targets": [QUEUE_PROPERTIES]
        }));
        decisions_document["extension_ownership_decisions"].as_array_mut().expect("decisions").push(json!({
            "fragment": "aws_test_queue/retired.json",
            "sha256": digest('f'),
            "owners": [{
                "rule_id": "E3698",
                "binding": "every_keyword",
                "disposition": "dedicated_rule",
                "targets": [QUEUE_PROPERTIES]
            }]
        }));

        let violations = resolve(&inventory_document(), &decisions_document, &synced_fragments())
            .expect_err("stale decisions must fail");

        assert_eq!(
            violations,
            vec![
                OwnershipViolation::StaleDigest {
                    fragment: INSTANCE_TYPES.to_string(),
                    reviewed: digest('e'),
                    extracted: digest('a'),
                },
                OwnershipViolation::StaleBinding {
                    fragment: QUEUE_DLQ.to_string(),
                    rule_id: "E3602".to_string(),
                    reviewed: FragmentBinding::RuleSelected,
                    extracted: FragmentBinding::EveryKeyword,
                },
                OwnershipViolation::StaleTarget {
                    fragment: QUEUE_DLQ.to_string(),
                    rule_id: "E3602".to_string(),
                    target: QUEUE_MISSING_PROPERTY.to_string(),
                },
                OwnershipViolation::StaleOwner { fragment: QUEUE_DLQ.to_string(), rule_id: "E3699".to_string() },
                OwnershipViolation::MultiplyOwned {
                    fragment: QUEUE_DLQ.to_string(),
                    target: QUEUE_PROPERTIES.to_string(),
                    rule_ids: vec!["E3602".to_string(), "E3699".to_string()],
                },
                OwnershipViolation::StaleFragment { fragment: "aws_test_queue/retired.json".to_string() },
            ]
        );
    }

    #[test]
    fn gate_reports_decisions_the_pipeline_cannot_represent() {
        let mut inventory_document = inventory_document();
        inventory_document["cfnlint_extension_owners"][QUEUE_DLQ]["owners"][0]["keywords"] =
            json!([QUEUE_PROPERTIES, QUEUE_MISSING_PROPERTY, TOPIC_PROPERTIES]);
        inventory_document["cfnlint_extension_owners"]["aws_test_queue/unsynced.json"] =
            json!({ "sha256": digest('d'), "owners": [] });
        let mut decisions_document = decisions_document();
        decision_owner(&mut decisions_document, QUEUE_DLQ, "E3602")["disposition"] = json!("schema_evaluated");
        decision_owner(&mut decisions_document, QUEUE_DLQ, "E3602")["targets"] =
            json!([QUEUE_PROPERTIES, QUEUE_MISSING_PROPERTY, TOPIC_PROPERTIES]);
        decision_owner(&mut decisions_document, INSTANCE_TYPES, "E3601")["disposition"] = json!("dedicated_rule");
        decision_owner(&mut decisions_document, REDRIVE_POLICY, "E3603")["disposition"] = json!("data_document");

        let violations = resolve(&inventory_document, &decisions_document, &synced_fragments())
            .expect_err("unrepresentable decisions must fail");

        let unsupported_fragment =
            |fragment: &str, rule_id: &str, detail: &str| OwnershipViolation::UnsupportedFragment {
                fragment: fragment.to_string(),
                rule_id: rule_id.to_string(),
                detail: detail.to_string(),
            };
        let unsupported_target = |target: &str, detail: &str| OwnershipViolation::UnsupportedTarget {
            fragment: QUEUE_DLQ.to_string(),
            rule_id: "E3602".to_string(),
            target: target.to_string(),
            detail: detail.to_string(),
        };
        assert_eq!(
            violations,
            vec![
                unsupported_fragment(
                    INSTANCE_TYPES,
                    "E3601",
                    "the extension sync extracts it as a data document, which only a data_document decision can own",
                ),
                unsupported_fragment(
                    QUEUE_DLQ,
                    "E3602",
                    "uses \"cfnGather\" at /cfnGather, which the targeted evaluator does not evaluate; change the \
                     disposition to dedicated_rule or not_enforced with a reason",
                ),
                unsupported_target(
                    QUEUE_MISSING_PROPERTY,
                    "the AWS::Test::Queue provider schema does not describe Properties/DelaySeconds",
                ),
                unsupported_target(TOPIC_PROPERTIES, "no provider schema describes AWS::Test::Topic"),
                unsupported_fragment(
                    REDRIVE_POLICY,
                    "E3603",
                    "it is reviewed as a data document, but the extension sync compiles it as a schema fragment",
                ),
                OwnershipViolation::UnsyncedFragment { fragment: "aws_test_queue/unsynced.json".to_string() },
            ]
        );
    }

    #[test]
    fn committed_decisions_load_and_agree_with_the_data_document_classification() {
        let path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("handwritten").join(format!("{OWNERSHIP_DECISIONS_NAME}.json"));

        let decisions = OwnershipDecisions::read(&path).expect("the committed decisions are well formed");

        let misclassified: Vec<String> = decisions
            .fragments
            .values()
            .flat_map(|decision| decision.owners.iter().map(move |owner| (decision, owner)))
            .filter(|(decision, owner)| {
                let stem = decision.fragment.rsplit('/').next().and_then(|file| file.strip_suffix(".json"));
                let synced_as_data_document = stem.is_some_and(is_data_document);
                synced_as_data_document != (owner.disposition == Disposition::DataDocument)
            })
            .map(|(decision, owner)| format!("{} owned by {}", decision.fragment, owner.rule_id))
            .collect();
        assert!(
            misclassified.is_empty(),
            "exactly the fragments the extension sync extracts as data documents may be decided as data_document: \
             {misclassified:?}"
        );
    }

    /// The gate and the build must accept and reject the same `schema_evaluated`
    /// fragments: every literal here runs through both, and whichever the
    /// grammar rejects, both reject with the grammar's own words.
    #[test]
    fn gate_and_build_accept_and_reject_schema_evaluated_fragments_identically() {
        let literals = [
            json!({ "if": { "required": ["DBClusterIdentifier"] }, "then": { "properties": { "BackupRetentionPeriod": false } } }),
            json!({ "if": { "properties": { "SourceDBInstanceIdentifier": false }, "required": ["Engine"] }, "then": { "required": ["BackupRetentionPeriod"] } }),
            json!({ "if": { "not": { "anyOf": [{ "required": ["A"] }, { "required": ["B"] }] } }, "then": false }),
            json!({ "not": { "anyOf": [{ "required": ["A"] }, { "required": ["B"] }] } }),
            json!({ "if": { "required": ["Tags"] }, "then": { "properties": { "Tags": { "items": { "required": ["Key"] } } } } }),
            json!({ "propertyNames": { "not": { "enum": ["AWS_REGION"] } } }),
        ];
        let mut decisions_document = decisions_document();
        decision_owner(&mut decisions_document, QUEUE_DLQ, "E3602")["disposition"] = json!("schema_evaluated");
        let certified_plan = |content: &Value| {
            json!({
                "extension_ownership": {
                    QUEUE_DLQ: {
                        "sha256": sha256_hex(&canonical_json(content).expect("the literal digests")),
                        "owners": [{
                            "rule_id": "E3602",
                            "disposition": "schema_evaluated",
                            "targets": [QUEUE_PROPERTIES]
                        }]
                    }
                }
            })
        };

        for content in literals {
            let mut synced = synced_fragments();
            synced.get_mut(QUEUE_DLQ).expect("the fixture syncs the fragment").content = content.clone();
            let gate_rejection = resolve(&inventory_document(), &decisions_document, &synced).err();
            let build_rejection = derive_extension_applications(
                &json!({ QUEUE_TYPE: [content.clone()] }),
                &certified_plan(&content),
                sha256_hex,
            )
            .err();

            match compile_fragment(&content) {
                Ok(_) => {
                    assert_eq!(gate_rejection, None, "the gate must accept {content}");
                    assert_eq!(build_rejection, None, "the build must accept {content}");
                }
                Err(grammar_error) => {
                    let detail = grammar_error.to_string();
                    assert_eq!(
                        gate_rejection,
                        Some(vec![OwnershipViolation::UnsupportedFragment {
                            fragment: QUEUE_DLQ.to_string(),
                            rule_id: "E3602".to_string(),
                            detail: detail.clone(),
                        }]),
                        "the gate must reject {content} with the grammar's words"
                    );
                    assert_eq!(
                        build_rejection,
                        Some(format!("{QUEUE_DLQ} (owner E3602) {detail}")),
                        "the build must reject {content} with the grammar's words"
                    );
                }
            }
        }
    }

    #[test]
    fn target_resolution_follows_refs_items_maps_and_composition_branches() {
        let schema = queue_schema();
        let resolve = |raw: &str| {
            let target = ResourcePropertyPath::parse_including_properties_root(raw).expect("target parses");
            unresolved_target_detail(&schema, &target)
        };

        for described in [
            QUEUE_PROPERTIES,
            "Resources/AWS::Test::Queue/Properties/RedrivePolicy/maxReceiveCount",
            QUEUE_TAG_KEYS,
            "Resources/AWS::Test::Queue/Properties/Attributes/*",
            "Resources/AWS::Test::Queue/Properties/Endpoint/Arn",
        ] {
            assert_eq!(resolve(described), None, "{described} is described by the provider schema");
        }
        assert_eq!(
            resolve("Resources/AWS::Test::Queue/Properties/Tags/Key").as_deref(),
            Some("the AWS::Test::Queue provider schema does not describe Properties/Tags/Key"),
            "an array property is entered only through its items"
        );
        assert_eq!(
            resolve("Resources/AWS::Test::Queue/Properties/Broken").as_deref(),
            Some("Properties/Broken ends at a '$ref' the AWS::Test::Queue provider schema cannot resolve")
        );
        assert_eq!(
            resolve("Resources/AWS::Test::Queue/Properties/Broken/Inner").as_deref(),
            Some("the AWS::Test::Queue provider schema does not describe Properties/Broken/Inner")
        );
    }

    #[test]
    fn decisions_reject_ambiguous_or_unexplained_reviews() {
        let rejected = |mutate: fn(&mut Value), expected: &str| {
            let mut document = decisions_document();
            mutate(&mut document);
            let error = OwnershipDecisions::from_json(&document.to_string())
                .err()
                .unwrap_or_else(|| panic!("a decision with '{expected}' must be rejected"));
            assert!(error.to_string().contains(expected), "expected '{expected}' in: {error}");
        };

        rejected(
            |document| {
                let duplicate = document["extension_ownership_decisions"][1].clone();
                document["extension_ownership_decisions"].as_array_mut().expect("decisions").push(duplicate);
            },
            "aws_test_queue/instancetype_enum.json is decided twice",
        );
        rejected(
            |document| document["extension_ownership_decisions"][0]["owners"][0]["reason"] = json!(" "),
            "rule W3604 is not_enforced, which needs a reason",
        );
        rejected(
            |document| document["extension_ownership_decisions"][1]["owners"][0]["reason"] = json!("explained"),
            "only a not_enforced decision states a reason, but rule E3601 does",
        );
        rejected(
            |document| {
                document["extension_ownership_decisions"][0]["owners"][1]["excluded_targets"][0]["reason"] = json!("")
            },
            "rule E3603 excludes Resources/AWS::Test::Queue/Properties/Tags/*/Key without a reason",
        );
        rejected(
            |document| {
                document["extension_ownership_decisions"][0]["owners"][1]["excluded_targets"][0]["target"] =
                    json!(QUEUE_PROPERTIES)
            },
            "rule E3603 states the target Resources/AWS::Test::Queue/Properties more than once",
        );
        rejected(
            |document| document["extension_ownership_decisions"][1]["owners"][0]["rule_id"] = json!("F3601"),
            "'F3601' is not a cfn-lint rule id",
        );
        rejected(
            |document| document["extension_ownership_decisions"][1]["sha256"] = json!("ABC"),
            "sha256 must be 64 lowercase hexadecimal characters",
        );
        rejected(
            |document| document["extension_ownership_decisions"][1]["fragment"] = json!("instancetype_enum.json"),
            "must name <directory>/<file>.json",
        );
        rejected(
            |document| document["extension_ownership_decisions"][1]["owners"][0]["targets"] = json!([]),
            "rule E3601 must name at least one target",
        );
        rejected(
            |document| document["extension_ownership_decisions"][1]["owners"][0]["owner"] = json!("someone"),
            "unknown field `owner`",
        );
    }

    #[test]
    fn inventory_rejects_malformed_extraction_output() {
        let rejected = |mutate: fn(&mut Value), expected: &str| {
            let mut document = inventory_document();
            mutate(&mut document);
            let error = ExtensionOwnerInventory::from_json(&document.to_string())
                .err()
                .unwrap_or_else(|| panic!("an inventory with '{expected}' must be rejected"));
            assert!(error.to_string().contains(expected), "expected '{expected}' in: {error}");
        };

        rejected(
            |document| {
                let owner = document["cfnlint_extension_owners"][QUEUE_DLQ]["owners"][0].clone();
                document["cfnlint_extension_owners"][QUEUE_DLQ]["owners"].as_array_mut().expect("owners").push(owner);
            },
            "rule E3602 is recorded twice",
        );
        rejected(
            |document| {
                document["cfnlint_extension_owners"][QUEUE_DLQ]["owners"][0]["keywords"] =
                    json!([QUEUE_PROPERTIES, QUEUE_PROPERTIES])
            },
            "names the target Resources/AWS::Test::Queue/Properties more than once",
        );
        rejected(
            |document| document["cfnlint_extension_owners"][QUEUE_DLQ]["owners"][0]["binding"] = json!("sometimes"),
            "unknown variant `sometimes`",
        );
        rejected(|document| document["cfnlint_extension_owners"] = json!({}), "must not be empty");
    }

    #[test]
    fn plan_reader_rejects_artifacts_the_gate_cannot_have_written() {
        let rejected = |mutate: fn(&mut Value), expected: &str| {
            let mut document = expected_plan_document();
            mutate(&mut document);
            let error = ExtensionOwnershipPlan::from_json(&document.to_string())
                .err()
                .unwrap_or_else(|| panic!("a plan with '{expected}' must be rejected"));
            assert!(error.to_string().contains(expected), "expected '{expected}' in: {error}");
        };

        rejected(
            |document| {
                document["extension_ownership"][REDRIVE_POLICY]["owners"].as_array_mut().expect("owners").reverse()
            },
            "owners must be sorted by rule id without repeats",
        );
        rejected(
            |document| {
                document["extension_ownership"][REDRIVE_POLICY]["owners"][1]["disposition"] = json!("dedicated_rule");
                document["extension_ownership"][REDRIVE_POLICY]["owners"][1]["targets"] = json!([QUEUE_PROPERTIES]);
                document["extension_ownership"][REDRIVE_POLICY]["owners"][1]
                    .as_object_mut()
                    .expect("owner")
                    .remove("reason");
            },
            "E3603, W3604 all evaluate the fragment at Resources/AWS::Test::Queue/Properties",
        );
        rejected(
            |document| {
                document["extension_ownership"][QUEUE_DLQ]["owners"][0]["targets"] =
                    json!(["Resources/AWS::Test::Queue/Metadata"])
            },
            "first segment after resource type must be 'Properties'",
        );
        rejected(|document| document["extension_ownership"] = json!({}), "extension_ownership must not be empty");
    }

    #[test]
    fn violations_name_the_way_ownership_is_wrong() {
        let fragment = || REDRIVE_POLICY.to_string();
        let rule_id = || "E3603".to_string();
        let target = || QUEUE_PROPERTIES.to_string();
        let categorized = [
            ("unbound:", OwnershipViolation::UninventoriedFragment { fragment: fragment() }),
            ("unbound:", OwnershipViolation::UnownedFragment { fragment: fragment() }),
            ("unbound:", OwnershipViolation::UnboundOwner { fragment: fragment(), rule_id: rule_id() }),
            (
                "unbound:",
                OwnershipViolation::UnboundTarget {
                    fragment: fragment(),
                    rule_id: rule_id(),
                    target: target(),
                    binding: FragmentBinding::EveryKeyword,
                },
            ),
            ("unsupported:", OwnershipViolation::UnsyncedFragment { fragment: fragment() }),
            (
                "unsupported:",
                OwnershipViolation::UnsupportedFragment { fragment: fragment(), rule_id: rule_id(), detail: target() },
            ),
            (
                "unsupported:",
                OwnershipViolation::UnsupportedTarget {
                    fragment: fragment(),
                    rule_id: rule_id(),
                    target: target(),
                    detail: target(),
                },
            ),
            ("stale:", OwnershipViolation::StaleFragment { fragment: fragment() }),
            (
                "stale:",
                OwnershipViolation::StaleDigest { fragment: fragment(), reviewed: digest('a'), extracted: digest('b') },
            ),
            ("stale:", OwnershipViolation::StaleOwner { fragment: fragment(), rule_id: rule_id() }),
            (
                "stale:",
                OwnershipViolation::StaleBinding {
                    fragment: fragment(),
                    rule_id: rule_id(),
                    reviewed: FragmentBinding::EveryKeyword,
                    extracted: FragmentBinding::RuleSelected,
                },
            ),
            ("stale:", OwnershipViolation::StaleTarget { fragment: fragment(), rule_id: rule_id(), target: target() }),
            (
                "multiply owned:",
                OwnershipViolation::MultiplyOwned {
                    fragment: fragment(),
                    target: target(),
                    rule_ids: vec![rule_id(), "W3604".to_string()],
                },
            ),
        ];

        for (category, violation) in categorized {
            let message = violation.to_string();
            assert!(message.starts_with(category), "{violation:?} must be reported as '{category}', got: {message}");
            assert!(message.contains(REDRIVE_POLICY), "the message must name the fragment: {message}");
        }
        assert_eq!(
            OwnershipViolation::UnboundTarget {
                fragment: fragment(),
                rule_id: rule_id(),
                target: QUEUE_TAG_KEYS.to_string(),
                binding: FragmentBinding::EveryKeyword,
            }
            .to_string(),
            "unbound: E3603 applies the fragment at every one of its keywords and lists \
             Resources/AWS::Test::Queue/Properties/Tags/*/Key for aws_test_queue/redrive_policy.json, but its \
             decision neither binds nor excludes that target"
        );
    }

    fn scratch_directory(name: &str) -> std::path::PathBuf {
        let directory = std::env::temp_dir().join(format!("data_source_ownership_{}_{name}", std::process::id()));
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir_all(&directory).expect("scratch directory");
        directory
    }

    fn write_sync_inputs(root: &Path, decisions_document: &Value) -> (std::path::PathBuf, std::path::PathBuf) {
        let upstream = root.join("upstream");
        let handwritten = root.join("handwritten");
        fs::create_dir_all(upstream.join("schemas")).expect("schemas directory");
        fs::create_dir_all(&handwritten).expect("handwritten directory");
        fs::write(upstream.join("schemas/aws-test-queue.json"), queue_schema().to_string()).expect("schema");
        fs::write(upstream.join(format!("{EXTENSION_OWNERS_NAME}.json")), inventory_document().to_string())
            .expect("inventory");
        fs::write(handwritten.join(format!("{OWNERSHIP_DECISIONS_NAME}.json")), decisions_document.to_string())
            .expect("decisions");
        (upstream, handwritten)
    }

    #[test]
    fn sync_writes_the_plan_when_the_gate_passes() {
        let root = scratch_directory("passing");
        let (upstream, handwritten) = write_sync_inputs(&root, &decisions_document());

        let stats = sync_extension_ownership(&upstream, &handwritten, &root, &synced_fragments())
            .expect("the inputs are readable");

        assert!(stats.errors.is_empty(), "unexpected violations: {:?}", stats.errors);
        let plan_path = root.join(format!("{EXTENSION_OWNERSHIP_NAME}.json"));
        let written = fs::read_to_string(&plan_path).expect("the plan is written");
        assert!(written.ends_with("}\n"), "the plan ends with a newline");
        assert_eq!(serde_json::from_str::<Value>(&written).expect("JSON"), expected_plan_document());
        assert!(ExtensionOwnershipPlan::read(&plan_path).is_ok(), "the written plan passes output verification");
    }

    #[test]
    fn sync_reports_every_violation_and_writes_no_plan_when_the_gate_fails() {
        let root = scratch_directory("failing");
        let mut decisions_document = decisions_document();
        remove_decision(&mut decisions_document, QUEUE_DLQ);
        let (upstream, handwritten) = write_sync_inputs(&root, &decisions_document);

        let stats = sync_extension_ownership(&upstream, &handwritten, &root, &synced_fragments())
            .expect("the inputs are readable");

        assert_eq!(
            stats.errors,
            vec![
                OwnershipViolation::UnboundOwner { fragment: QUEUE_DLQ.to_string(), rule_id: "E3602".to_string() }
                    .to_string()
            ]
        );
        assert_eq!(stats.files_written, 0);
        assert!(!root.join(format!("{EXTENSION_OWNERSHIP_NAME}.json")).exists(), "a failed gate writes no plan");
    }
}

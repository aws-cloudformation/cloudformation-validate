//! The reviewed extension ownership decisions in
//! `data-source/handwritten/extension_ownership_decisions.json` hand each
//! extension check to the rule that reports it. A decision naming a
//! hand-written rule, or the data tables hand-written rules read, holds only
//! while that rule is registered, so the decisions are checked against the
//! registry on every build rather than only when the maintainers' sync runs.

use rules::{RuleOrigin, lookup_rule};
use serde_json::Value;

const DECISIONS: &str =
    concat!(env!("CARGO_MANIFEST_DIR"), "/../data-source/handwritten/extension_ownership_decisions.json");

/// Dispositions under which an existing hand-written rule reports the owner's
/// check under its own rule id.
const HAND_WRITTEN_DISPOSITIONS: [&str; 2] = ["dedicated_rule", "data_document"];

struct DecidedOwner {
    fragment: String,
    rule_id: String,
    disposition: String,
}

fn decided_owners() -> Vec<DecidedOwner> {
    let contents = std::fs::read_to_string(DECISIONS).expect("the decisions are committed");
    let document: Value = serde_json::from_str(&contents).expect("the decisions are JSON");
    let decisions = document["extension_ownership_decisions"].as_array().expect("decisions are an array");
    decisions
        .iter()
        .flat_map(|decision| {
            let fragment = decision["fragment"].as_str().expect("fragment").to_string();
            decision["owners"].as_array().expect("owners are an array").iter().map(move |owner| DecidedOwner {
                fragment: fragment.clone(),
                rule_id: owner["rule_id"].as_str().expect("rule id").to_string(),
                disposition: owner["disposition"].as_str().expect("disposition").to_string(),
            })
        })
        .collect()
}

#[test]
fn checks_handed_to_hand_written_rules_name_registered_source_rules() {
    let hand_written: Vec<DecidedOwner> = decided_owners()
        .into_iter()
        .filter(|owner| HAND_WRITTEN_DISPOSITIONS.contains(&owner.disposition.as_str()))
        .collect();

    let mismatches: Vec<String> = hand_written
        .iter()
        .filter_map(|owner| {
            let DecidedOwner { fragment, rule_id, disposition } = owner;
            match lookup_rule(rule_id) {
                Some(rule) if rule.origin == RuleOrigin::CfnLint => None,
                Some(rule) => {
                    Some(format!("{fragment}: {rule_id} ({disposition}) is registered with origin {}", rule.origin))
                }
                None => Some(format!("{fragment}: {rule_id} ({disposition}) is not a registered rule")),
            }
        })
        .collect();

    assert!(!hand_written.is_empty(), "the committed decisions hand checks to hand-written rules");
    assert!(
        mismatches.is_empty(),
        "a decision may hand a check only to a registered source-origin rule:\n{}",
        mismatches.join("\n")
    );
}

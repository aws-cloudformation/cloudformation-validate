---
inclusion: auto
name: product
description: Use for CloudFormation rule semantics, severity, origin, compatibility or product scope.
---

# Product Context

## What this is

cloudformation-validate — a fast, offline, embeddable validator for AWS CloudFormation templates. It parses a template
(JSON or YAML) and returns structured diagnostics — schema violations, semantic errors, security concerns, and
best-practice suggestions — at author-time, before deployment. All rules and resource schemas compile into the binary:
no network, no credentials, no runtime fetching.

It ships as a Rust CLI (`cfn-validate`), an embeddable Rust library, a Node.js package (WASM), a Python package, a Go
module, and a JVM library (Kotlin/Java) — all backed by the same validation core.

## The problem

Developers and agentic workflows get no IaC diagnostics until deployment time. The existing ecosystem (cfn-lint, Guard,
Hooks, ValidateTemplate, CFN Language Server) is fragmented — each tool forces trade-offs between schema correctness,
embeddability, offline capability, and author-time feedback.

This engine unifies them into one embeddable runtime with sub-second, structured diagnostics for humans and agents.

## Goal

For every template, cloudformation-validate must provide diagnostics, rule documentation and remediation guidance
at least as accurate and useful as cfn-lint's. Aim to improve on it wherever a template author would benefit.

- **Accuracy.** Catch real defects, preserve valid findings and avoid false positives on accepted behavior. Use a
  severity that reflects the consequence. A deployable template can still warrant a security or best-practice warning.
- **Usefulness.** Point to the resource or property the author needs to change. Explain what is wrong, why it
  matters and how to correct it. Rule documentation should explain when the rule applies and show a valid correction
  where an example clarifies the guidance.

The broader product goals include improving on cfn-lint and cloudformation-guard in accuracy, customizability
(Rego, CEL, Guard DSL and compliance packs) and performance (sub-second validation per template).

Consumers in priority order: IDE language servers, CI/CD, agentic workflows, AWS services, direct CLI.

## Severity model

| Severity | Prefix | Meaning                                                                     |
|----------|--------|-----------------------------------------------------------------------------|
| Fatal    | F      | Provider-schema or template-language violation that CloudFormation rejects. |
| Error    | E      | Issue likely to cause deployment failure or wrong runtime behavior.         |
| Warn     | W      | Security risk, deprecation, compatibility issue, or risky pattern.          |
| Info     | I      | Best practice, optimization, or contextual guidance.                        |
| Debug    | D      | Internal diagnostic detail.                                                 |

The enum variant is `Warn`, not `Warning`. Serialized form is `WARN`.

Fatal severity is reserved for Schema-origin violations CloudFormation provably rejects: compiled provider-schema
constraints and CloudFormation-defined template structural, syntax, and shape rules. Non-Schema semantic, security,
and best-practice judgments belong to E/W/I. cfn-lint-sourced rules keep their original E/W/I severity.

## Relationship to cfn-lint — compatibility evidence

Use CloudFormation schemas, documentation and intrinsic semantics to predict and explain behavior. Actual
CloudFormation deployments establish what the service accepts or rejects for the tested inputs and region. cfn-lint
can be wrong in either direction. If it reports a deployment error for an input the service accepts, preserve that
valid case. If it misses an input the service rejects for the condition under test, report the defect.

cfn-lint has no Fatal severity: both **Fatal (F)** and **Error (E)** here map to a cfn-lint **Error**. A Fatal rule
promoted from a cfn-lint Error keeps the cfn-lint number with the prefix changed (e.g. `F3006` ↔ cfn-lint `E3006`).
The numbering relationship does not make cfn-lint the source of truth for the rule's behavior. A rule whose number
matches cfn-lint SHOULD implement the same check and behave similarly on firing and location, including a
schema-grounded E→F promotion with the same numeric portion.

Compare cfn-lint-sourced E/W/I rules on **firing and location**. Investigate mismatches using the
[diagnostic verification procedure](diagnostic-verification.md). When service behavior warrants a divergence,
document the evidence and protect the triggering case and its valid control with regression coverage.
Comparison and audit reports may show nonzero false-positive or false-negative counts against cfn-lint.
Explain each verified discrepancy using the observed CloudFormation result. Bring proposed divergences with
missing deployment evidence to the maintainer before changing the rule.
`scripts/compare_cfnlint.py` matches rule ID, resource and path. Read the actual message and documentation to judge
whether the author can locate, understand and fix the problem. Compare Guard DSL rules against `cfn-guard validate`.

A finding that cfn-lint does not emit is a **candidate false positive** when the rule has a cfn-lint equivalent. It must
be investigated and is accepted only when authoritative evidence shows that the finding is correct and regression
tests protect the intended behavior. It must not be relabeled as an "engine-extra" merely to excuse the mismatch.

### Rule origin taxonomy

For each rule in `rules/src/registry.rs`, its TRUE origin is, in priority order:

1. **Schema** — the check is grounded in the compiled CloudFormation resource schemas or in CloudFormation-defined
   template syntax and shape (template sections, required properties, types, enums, patterns, value constraints).
   These rules are **Fatal or Error** and are classified as Schema **even when cfn-lint performs the same check** —
   what makes them Schema is that CloudFormation itself defines the contract, not that a linter also checks it. A
   Schema rule promoted from a cfn-lint Error keeps the cfn-lint number with the prefix changed (e.g.
   `E3006` → `F3006`).
2. **Exact cfn-lint ID → CfnLint** — only for rules that are *not* schema-grounded (semantic, cross-resource,
   security, best-practice checks).
3. **Engine ID that aliases a cfn-lint rule → CfnLint** (split/generic, e.g. `E9003`/`E9004` ← `E1010`,
   `E9006` ← `E3690`), again only when not schema-grounded.
4. **Otherwise → Engine** (or `Engine(collision)` if the number exists under another prefix).

**Rule numbering:** a number cfn-lint uses is reserved for the equivalent check — if `cloudformation-validate`
implements that check, it uses the same number (prefix promoted E→F when schema-grounded); it must never reuse a
cfn-lint number for a *different* check. Engine-assigned rules — both aliases of split/generic cfn-lint rules and
engine-extra rules — get their own numbers in the **9xxx** range (e.g. `E9003`, `W9003`).

A rule is **"engine-extra"** (a correct finding cfn-lint never emits) *only* when it has no cfn-lint equivalent at
all: true origin `Engine`/`Engine(collision)`, or a Schema Fatal with no cfn-lint promotion. Rules with *any* cfn-lint
equivalent are excluded from "engine-extra"; unmatched behavior follows the evidence-based mismatch procedure above.
**W9003** is a known intentional divergence: cfn-lint coerces silently while this engine warns.

## Non-negotiable principles

These apply to every change. No exceptions.

- No half measures. Only completely correct solutions. Quick patches that leave root causes unaddressed are not
  acceptable.
- Derive validation behavior from CloudFormation's contracts and semantics. External tools provide comparison evidence,
  not unquestionable truth.
- No silent failures. Unexpected states produce errors, never plausible-looking defaults.
- No hard crashes. Errors and exceptions never panic the process — they propagate through the language boundary
  layers (JVM, Python, Go, WASM) as catchable errors so callers can handle them.
- Fatal rules must reflect what CloudFormation itself rejects based on compiled provider schemas or the template
  language's structural, syntax, and shape rules.
- Investigate cfn-lint mismatches; preserve compatibility when it is correct and intentionally diverge when stronger
  evidence proves that it is not.
- Rego and CEL engines must have parity — same rules, results, severities, messages — but parity is a consequence of
  correctness, not permission to align on an incorrect result.
- For every engine mismatch, determine the correct behavior from first principles, preserve an engine that already
  implements it, and fix the incorrect engine or shared layer. Never regress the correct engine or remove or suppress
  a valid finding solely to make the outputs match. Remove a finding only when authoritative evidence proves that it is
  a false positive, with focused regression coverage for the corrected behavior.
- Zero false positives against valid CloudFormation behavior and `resources/templates/good/`.
- Every validation-behavior fix is validated end-to-end on a real template with both `inspect` and `cfn-validate`.

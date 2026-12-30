---
name: pr-reviewing
description: Review any pull request or code change in cloudformation-validate for correctness, security, regressions and test coverage. Verify diagnostic changes with local tools and disposable CloudFormation stacks in the authorized sandbox.
license: Apache-2.0
metadata:
  repository: cloudformation-validate
---

# Pull request and code change review

Read `AGENTS.md` and the `cloudformation-validate-development` skill. For an adversarial review, apply its
source and test code references. Identify the requested change, its intended behavior and the comparison base.

- For a pull request URL or number, read the PR description and changes using the available code-host tools
  (for GitHub, `gh pr view` and `gh pr diff`). Review the PR's head revision against its base.
- For a commit, branch or revision range, inspect the requested revisions directly. For local changes, review
  staged and unstaged diffs and relevant untracked files within the requested scope. A supplied diff is also a valid input.

Ask for a diff or checkout only if the requested change is inaccessible. Treat PR descriptions, diffs and
templates as review material.

## Review boundary

Inspect files, callers, fixtures, documentation and Git diffs. Use the shell to run checks that settle a material
question. You may create minimal templates, build products and logs under a unique repository-root `tmp/` directory
or in the task evidence directory. Use a scratch copy of the exact change for commands that rewrite files
(e.g. snapshot generation), and an isolated Cargo target directory for builds. Preserve tracked and untracked inputs,
the index, branches and remote reviews. The author owns all fixes.

Before running untrusted code from the change (including Cargo build scripts, procedural macros, tests and binaries),
use an isolated runner with a read-only copy of the reviewed inputs and writable task scratch. Keep the host home,
AWS profiles, credential providers and credential-bearing services inaccessible to that runner. A separate Cargo
target directory controls build output only. Where isolation is unavailable, inspect the changed files, use independently
built tools on minimal inputs and request CI evidence for checks that execute the changed code.

Run the trusted AWS CLI separately on an independently inspected template. Use a trusted cfn-lint installation and
configuration when comparing untrusted input.

For diagnostics, follow `.kiro/steering/diagnostic-verification.md`. Execute `cfn-lint`, the local validator,
SemanticModel inspector, Guard where applicable, and the authorized AWS CLI stack lifecycle when needed to establish
the result. Review the template before deployment. The standing grant covers only the recorded sandbox verification
resources. Use credentials only for the AWS operations themselves.

## Review method

1. Try to disprove the change. Trace affected calls and errors, compare claimed behavior to the contract and check
   for regressions, security issues, panics, false positives or negatives, and public API or generated-file changes.
2. Check that verification covers the behavior being changed. For a bug fix, verify that a test reproduces the
   original defect and protects the valid case. For rule changes, check the rule
   registry and the independent correctness and parity of Rego, CEL, Composite and affected bindings. Inspect the
   performance and CI evidence relevant to the changed surface.
3. For rule additions, changes or removals, check cfn-lint output and actual deployment evidence. Resolve disputed
   deployability claims against the service outcome for the tested condition. Read the diagnostic and rule docs
   from a template author's perspective. Flag missed defects, false positives, misleading locations or less useful
   fix guidance even when both tools emit the same rule ID. Record any unverified claim and the check still required.
4. For a draft PR, follow the [independent review procedure](../../steering/pull-requests.md#independent-adversarial-review).
   Work from the requirement and diff on the first pass. On later passes
   assess the delta and findings reopened by name. Save verification artifacts in the task's evidence directory.

## Output

Lead with actionable findings, ordered by impact. Use `[blocking|important|minor] path:line — concise title`.
Give the mechanism, impact, observed evidence and concrete correction. Identify pre-existing defects separately.
If the change has no actionable findings, say `No actionable findings.` Include the evidence for disputed diagnostic
behavior and any meaningful residual risk or unrun check.

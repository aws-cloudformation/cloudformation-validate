# cloudformation-validate

This repository ships an offline CloudFormation validator as a Rust CLI and library and as JVM, Node.js, Python and Go
packages. Rules and schemas compile into the shipped artifacts. Live AWS calls belong to developer verification only.

For every template, cloudformation-validate **must match or exceed cfn-lint** in diagnostic accuracy and usefulness,
including the quality of rule documentation and remediation guidance. cfn-lint can miss real defects or flag valid
templates. What an actual CloudFormation deployment accepts or rejects is the ground truth for deployability.

## Start here

1. Follow `.kiro/steering/private-context.md` before planning or editing. Read the operator's CloudFormation
   deployment profile and external tool checkout paths from `.kiro/private/`.
2. Follow `.kiro/steering/version-control.md`. Read the steering relevant to the task under `.kiro/steering/`:
   `product.md` for diagnostic semantics, severity and rule origins, `structure.md` for crate ownership and public
   contracts, and `tech.md` for implementation conventions, commands and verification.
3. Choose the role below. Read its `.kiro/skills/<role>/SKILL.md` even if the client has no skill picker. For
   implementation planning, coding, tests or review, also load `cloudformation-validate-development` and its
   applicable source and test references. Inspect relevant callers, fixtures and sibling files.
4. For project setup, client invocation and upstream documentation, see `.kiro/steering/agent-setup.md`.
   For GitHub pull requests and independent review rounds, read `.kiro/steering/pull-requests.md`.

| Role | Responsibility |
| --- | --- |
| `authoring` | Requirements, designs, implementation plans, documentation and PR descriptions. |
| `development` | Scoped implementation, including agent configuration and steering, and verification of the changed behavior. |
| `pr-reviewing` (agent name `pr-reviewer`) | Independently review any pull request or code change in this project. For diagnostic changes, run local checks and use disposable verification stacks under the sandbox procedure. Leave the reviewed files and Git state untouched. |

Stay within the selected role. Hand implementation findings back to the author or developer.

## Working agreements

- Define the expected outcome and how to verify it before editing. For a diagnostic bug, reproduce it on a template,
  inspect the SemanticModel, trace the cause to its source and identify affected rules, engines and consumers.
  Prefer a shared-layer fix when the cause is shared.
- Derive expected behavior from CloudFormation contracts. Rego and CEL implement built-ins independently. Composite
  uses the CEL built-ins. All three and every binding must agree on rule ID, severity, location and message.
  Rule metadata belongs in `src/rules/src/registry.rs`.
- Return errors for unexpected states and preserve public APIs and serialized report formats. Obtain the
  maintainer's decision before changing these contracts, adding or upgrading a dependency (including lockfiles
  and binding manifests), editing GitHub workflows or release tooling, deleting data or removing a finding.
  Surface a proposed divergence from cfn-lint when deployment evidence is missing.
- Run Cargo from `src/`. For Rust edits capture format, workspace Clippy and the narrowest relevant tests.
  For rule changes also follow `.kiro/steering/diagnostic-verification.md`. GitHub workflows exercise the four
  packaged bindings. Run their build scripts or test runners locally only on explicit request.
- Maintainers own regeneration of `src/data-source/generated/`. Stop before editing it or running its pipeline.
  Developers regenerate `src/resources/expected/` when diagnostics legitimately change. Release binaries and binding
  artifacts are workflow-owned. Preserve unrelated changes.
- Keep scratch templates, logs, decisions and evidence under repository-root `tmp/` or the assigned task evidence
  directory. Record commands, inputs and observed results. Run checks that exercise the changed artifact.
- Leave shared changes unstaged and uncommitted. The human pushes, tags and publishes releases, including
  packages to crates.io, npm, Maven Central, PyPI and Go. Changes to AWS credentials or resources outside the
  operator's scoped sandbox verification grant require the maintainer's decision.

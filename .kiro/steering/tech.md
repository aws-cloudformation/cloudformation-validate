---
inclusion: auto
name: tech
description: Use for implementation, code review, build and test commands, engine parity or performance measurement.
---

# Technology Stack and Development Rules

## Language and toolchain

- Rust Cargo workspace under `src/` (edition and resolver are set in `src/Cargo.toml`)
- Toolchain pinned by `src/rust-toolchain.toml` (includes `rustfmt`, `clippy`, and the `wasm32-unknown-unknown` target)
- `unsafe_code` is **forbidden** workspace-wide; clippy `correctness`/`suspicious`/`style`/`complexity`/`perf` are deny
- Release profile: LTO fat, codegen-units 1, opt-level 3, debuginfo stripped. A `ci` profile inherits it with LTO off
  and 16 codegen units for CI test builds only; shipped artifacts always use `release`
- Key deps: `regorus` (Rego), CEL interpreter (custom rules), `serde`/`serde_json`/`yaml-rust2`, `log`/`env_logger`

## Build-time code generation

The `data-source` crate downloads CloudFormation provider schemas, syncs cfn-lint data, applies patches/extensions, and
generates schema-validator artifacts and (data-driven) CEL rules. `data-source/build.rs` compresses generated and
hand-maintained JSON artifacts (zstd) and exposes them as lazy byte constants via the `data-source::embedded` API.
Rego policies remain hand-written in `rego-engine/handwritten/rego/`; `rego-engine/build.rs` discovers and embeds those
package-local policies. Everything compiles into the binary — no runtime fetching.

`data-source/generated/` is committed generated code — **never hand-edit it, and never run the regeneration
pipeline yourself**. Regeneration is a maintainer-run operation; if a change requires regenerating these artifacts,
stop and ask the user to run it.

The `build-artifacts` workflow owns generated binding artifacts. When the operator requests local binding tests,
preserve pre-existing changes and restore only generated outputs created by that task.

## Cargo usage and change-appropriate validation

All `cargo` commands run from `src/` (the Cargo workspace root is `src/`, not the repository root). Select
checks by the behavior and artifact changed, not from a blanket checklist. Run a command only when it can exercise the
change. A diagnostic investigation or review can run checks to establish behavior on an existing patch or template.
For mixed changes, apply the union of the relevant checks.

```bash
cd src

# Build
cargo build                                   # whole workspace (debug)
cargo build -p cfn-validate                   # CLI -> target/debug/cfn-validate (add --release for optimized)

# Core Rust tests — only when these tests exercise the changed behavior
cargo test -p cloudformation-validate-cel-engine <name>               # single crate / filtered test — preferred while iterating
mkdir -p ../tmp
cargo test --workspace > ../tmp/test-output.txt 2>&1       # broad core changes only
# CI runs both plain workspace tests and coverage:
# cargo test --locked --profile ci --workspace --no-fail-fast
# cargo llvm-cov --locked --profile ci --workspace --no-fail-fast

# Required after every Rust source change
cargo fmt --all
cargo clippy --locked --all-targets --workspace -- -D warnings
```

Apply these rules when choosing validation:

- **Rust source.** From `src/`, capture the command, output and exit status for `cargo fmt --all`,
  `cargo clippy --locked --all-targets --workspace -- -D warnings` and the narrowest `cargo test` that exercises
  the change. Use the full workspace suite only for broad cross-crate changes that need that coverage.
- **Binding changes.** Keep the same tests in JVM, Node.js, Python and Go. Add or update each case in all four
  together and retain every existing case. For changes that can affect diagnostics, keep or add assertions for
  the same rule ID, severity, location and message as the Rust library and CLI. Capture the Rust evidence locally.
  GitHub workflows run the packaged consumer tests after the maintainer pushes. Run binding build scripts or test runners locally,
  or download their toolchains, only on explicit request. For binding Rust changes capture Rust format, workspace
  Clippy and the narrowest Rust tests that exercise the change.
- **Non-Rust-only changes** such as documentation, GitHub workflows, scripts, or binding-language code: do not run
  Cargo format, clippy, or tests unless the changed file is a Cargo/build input and the command actually exercises it.
  Use the relevant syntax checker or dry-run. For a CLI or helper script fix, capture the script's output before and
  after the change. Do not add separate test files for scripts.
- **Rule, schema-data, or template changes:** run the focused validator, parity, corpus, and snapshot checks that
  exercise the changed diagnostics. A file being non-Rust does not remove those domain-specific requirements, but it
  also does not justify unrelated Cargo tests.

Regenerate the snapshot files (`resources/expected/validation_reports*.json`) after any change that alters diagnostics:

```bash
cargo run --release -p resources --example generate_validation_reports
```

It runs all three engines (rego, cel, composite) on the whole corpus in parallel, verifies `rego == cel == composite`,
and rewrites the snapshot chunk files. The composite report is the one persisted; with no custom rules it matches the
standalone Rego and CEL engines.

## Reference projects — compatibility evidence

Derive expected validation behavior first from CloudFormation's schemas, documented syntax, and intrinsic/resource
semantics, using focused valid and invalid templates. Then compare against the applicable external implementation.
For every added, updated or removed rule follow `diagnostic-verification.md` for the lint comparison and sandbox deployment.

- **cfn-lint** (E/W/I rules): `cfn-lint <template>` — a rule whose number matches cfn-lint SHOULD implement the same
  check and agree on firing and location where cfn-lint is correct, including an E→F promotion with the same numeric portion. Use the
  comparison to identify behavior to investigate. Document an intentional divergence with actual sandbox deployment
  evidence and focused regression coverage for accepted and rejected cases.
- **cloudformation-guard** (Guard DSL): `cfn-guard validate -d <template> -r <rules.guard>` — Guard findings must
  match Guard's evaluation. `guard-translator` runs the Guard evaluator (`cloudformation-guard-lang`) against the
  authored template, so a mismatch points at the authored-template rendering in `template-model` or the finding-to-
  diagnostic mapping in `validation-engine`, never at an engine.

Resource-schema Fatal rules are validated against the compiled CloudFormation provider schemas; template-language
Fatal rules are checked against CloudFormation-defined structural, syntax, and shape rules. All must reflect what
CloudFormation itself rejects, not the behavior of any external linter.

## Debugging and analysis tools

Use these, not `println!` or ad-hoc logging.

### inspect — use this first

`cargo run -p cloudformation-validate-template-model --example inspect -- <template>` — dumps the full SemanticModel. Always start here when
debugging. If the model is wrong, fix `template-model`.

### cfn-validate

```bash
cargo run -p cfn-validate -- <template|dir> --engine rego|cel|composite --format standard|detailed --level fatal|error|warn|info|debug
cargo run -p cfn-validate -- --list-rules
```

Run all three selectors (`rego`, `cel`, `composite`) and verify their outputs agree. `composite` (the default) reuses
the CEL built-ins (which also host custom CEL and Guard rules) and layers an external-only Rego engine for custom Rego
rules, so it is not a third built-in implementation — diagnose any built-in-rule mismatch in the Rego or CEL
implementation and fix it there.

### Python scripts in `scripts/`

- `compare_cfnlint.py` compares cfn-validate output against the cfn-lint snapshots. Read `CFN_LINT_ROOT` from
  `.kiro/private/` using the [private context lookup](private-context.md) for manual syncs, comparisons and snapshot updates. To regenerate
  committed reports, first copy the full project corpus into the cfn-lint checkout's `test/fixtures/templates/`,
  preserving existing fixtures. Run `scripts/update_snapshot_results.sh --auto-discover` from that checkout.
  Then run `python3 scripts/compare_cfnlint.py --cfn-lint-root "${CFN_LINT_ROOT:?}"` from this repository's
  root with `CFN_LINT_ROOT` set to that same directory. Investigate false-positive and false-negative candidates.
- `compare_benchmarks.py` — runs the benchmark harnesses of every binding (native `cfn-benchmark`, WASM, JVM, Python,
  Go) with the Rego and composite engines for three scenarios — `builtin` (built-in rules only), `custom` (every
  `.rego` file in `resources/rules` loaded as a custom Rego pack), and `guard` (every `.guard` file loaded as a Guard
  rule pack) — and writes the single `scripts/snapshots/benchmark_comparison.md` with a cross-scenario rule-pack-cost
  summary plus the full engine × binding comparison per scenario. Needs GNU `/usr/bin/time` (or
  `CFN_BENCHMARK_TIME_BIN`). The `benchmark` workflow runs every scenario in one job and uploads only that report.
- `audit_rule_categorization.py` — audits rule registry for categorization consistency
- `generate_licenses.py` — generates third-party license files

### Debugging approach

If deeper investigation is needed, write a small standalone script or Rust example that isolates the behavior.
All temporary files, debug scripts, scratch artifacts, and tool output go in `./tmp/` at the project root. Never
scatter debug artifacts across the source tree.

### Code navigation — use LSP

Use the `code` tool's LSP operations (`goto_definition`, `find_references`, `get_hover`, `search_symbols`) to search,
navigate, refactor, and understand the codebase. LSP gives precise, compiler-aware results — prefer it over text-based
grep/search for anything involving symbols, types, call sites, or trait implementations.

## Fix priority order

Engine parity is a correctness invariant, not an instruction to force identical output by any means. When the engines
mismatch, first derive the expected behavior from CloudFormation schemas, documentation, specifications, and semantics.
Preserve an engine that already has the correct behavior, and fix the incorrect engine or the shared layer where the
defect originates. Never regress the correct engine or remove or suppress a valid finding merely because the other
engine misses it. Remove a finding only when first-principles evidence establishes that it is a false positive, and add
focused regression coverage for the corrected behavior.

Apply fixes at the highest-leverage layer, in this order:

1. `template-model` first — benefits every downstream engine and schema validator simultaneously.
2. `data-source` pipeline enrichment — both engines inherit the fix automatically.
3. Only if neither applies — `schema-validator`, `rego-engine`, or `cel-engine`. Apply the behavior fix wherever it is
   needed so both engines are correct in the same change. Parity is non-negotiable.

## Verification evidence

For every change that could affect diagnostics, verify the expected finding on a triggering template and its absence
on a valid control. Follow [diagnostic verification](diagnostic-verification.md) for engine runs, cfn-lint comparison
and CloudFormation evidence. Capture `cfn-validate` output for each engine and the full corpus snapshot generator
output showing all three agree. Compare findings per template against the pre-change snapshots, including fixtures
in `src/resources/templates/good/` and `src/resources/templates/bad/`. Check every added or lost finding against the
rule's contract. Fix any new false positive or false negative before accepting the updated snapshots.

For every rule addition, modification or deletion and every code change that could affect validator performance,
default to a focused local microbenchmark. Compare release builds of the base revision (normally `main`) and the
change on the same host. Use the same fixture, affected engine, warmups and iterations for each pair of runs.
Measure the affected path, record peak resident memory when relevant and check validation reports for new budget
exhaustion. Repeat noisy measurements and fix any reproducible regression, even when CI thresholds pass.

Reserve the full local comparison for cases that need broader analysis, such as a regression that appears only
across a mix of workloads. [Local benchmark commands](../../src/performance-harness/README.md#run-locally)

## Code quality — mandatory for every code change

Follow the `cloudformation-validate-development` skill (`.kiro/skills/cloudformation-validate-development/`): its
`references/source-code-rules.md` applies to all source code and `references/test-code-rules.md` applies to all test
code. Before writing any code, read sibling files in the same directory to learn existing patterns, naming, error
handling, and style — then match them.

Project-specific rules on top of the skill:

- Never put rule IDs (e.g. `E3012`, `W2001`) in code comments — rule IDs can change and the comment goes stale.
  Describe the behavior, not the ID.
- **Do not reference cfn-lint in code comments** — not by name and not by euphemism ("reference linter", "the linter",
  "the baseline tool"); an indirect reference is still a reference. This is a standalone tool; cfn-lint may only be
  named in Python scripts (`scripts/`), in `src/data-source` (the build-time pipeline that syncs cfn-lint data), and
  in the rule registry (`rules/src/registry.rs`).
- **Never reference CEL in `rego-engine` or Rego in `cel-engine`.** The engines are standalone.
- Imports from other workspace crates always at the top of the file — no inline `crate::` paths. External crates
  follow standard Rust conventions. Exception: `bindings-jvm` and `bindings-wasm`.
- Strings and constants reused across crates are defined once in an appropriate shared crate.

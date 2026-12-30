---
name: cloudformation-validate-development
description: Engineering standards for implementing, debugging or reviewing cloudformation-validate source, tests and rules. Use for implementation planning, engine parity, schema correctness, binding contracts and selecting verification.
license: Apache-2.0
metadata:
  repository: cloudformation-validate
---

# Implementation and review standards

Start with the relevant callers, sibling code, existing tests and a concrete example of the desired behavior.

- Apply the [source code rules](references/source-code-rules.md) when writing or reviewing source and
  the [test code rules](references/test-code-rules.md) when writing or reviewing tests.
- Apply the per-template cfn-lint quality standard in `.kiro/steering/product.md` when implementing or reviewing
  rules. Verify both the finding and the guidance an author receives. The same steering covers severity, rule
  numbering, origins and compatibility. For crate boundaries,
  registration, diagnostic spans and FFI errors, read `.kiro/steering/structure.md`.
- Follow `.kiro/steering/tech.md` for Cargo commands, error handling, code conventions and verification by changed
  surface. For diagnostic changes and reviews, also follow `.kiro/steering/diagnostic-verification.md`.
- For a diagnostic defect, reproduce the behavior with `cfn-validate` or the `inspect` SemanticModel dump on a
  fixture under `src/resources/templates/`. Record the file and line that cause it, explain the mechanism and
  rule out competing explanations with observed evidence. Identify the affected rules, crates, engines and
  bindings. Ground the expected result in CloudFormation schemas, documentation or semantics.
- For any bug fix, capture a failing test, fixture or script invocation before editing and repeat it after the
  fix. If the evidence leaves the cause or expected behavior uncertain, report the open question to the
  maintainer before implementing the fix.
- Keep changes at the layer that owns the behavior. Preserve an engine that already implements the correct behavior.
  Verify both a triggering example and a valid counterexample against the actual change. Capture the inputs,
  commands and observed outputs and review the final diff against the acceptance criteria.

## Performance and diagnostic accuracy

- Adding, modifying or deleting a rule must never degrade validator performance. The same requirement applies to
  any code change that can affect performance. Use focused microbenchmarks for local comparisons by default.
  Run the full performance harness when the change requires broader analysis.
- Every code or rule change must introduce zero new false positives and zero new false negatives. Verify that
  each new finding matches the rule's contract and that previously reported genuine issues still receive a finding.

Use the [verification procedure](../../steering/tech.md#verification-evidence) to compare performance and diagnostics
with the pre-change revision.

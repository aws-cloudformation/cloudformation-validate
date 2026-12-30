---
inclusion: manual
---

# Preparing and reviewing GitHub pull requests

## Intake and evidence

Work from the maintainer's request. Monitor GitHub issues, pull requests or CI runs when requested.
Record decisions and their supporting evidence as the work progresses.

For a change to validator behavior, establish the following before implementing it.

- Reproduce the behavior with `cfn-validate` or the `inspect` example's SemanticModel dump on a template under
  `src/resources/templates/`. Establish the expected result from CloudFormation schemas, documentation or
  semantics. For a disputed deployability claim, follow [diagnostic verification](diagnostic-verification.md).
- Identify the root cause at a file and line, explain its mechanism and show evidence that rules out competing
  explanations. Name the affected crates, engines, bindings and rules.
- For a bug fix, identify and capture a test or fixture that fails before the fix and passes after it.
  For other work, record why failing-first evidence does not apply.

If the evidence leaves a material question open, explain what remains to the maintainer and continue independent
work. Save reproduction inputs, actual command output, measurements and review results under the project's
ignored `tmp/` directory or the evidence directory assigned to the task.

## Branches and evidence retention

Follow the [version-control rules](version-control.md). For a PR, confirm its base and head before reviewing.
Capture build, measurement and verification results against the same changes. Keep credentials, dependencies,
build products and machine-local logs out of review diffs. Share the evidence needed to reproduce a finding.

## Scheduling dependent reviews

When a change spans several PRs, link the related PRs and identify their dependencies in their descriptions.
Review independent changes separately. For a stacked PR, compare its head against its predecessor's branch.
After the predecessor merges, check the dependent PR's base and diff again and flag any conflict for the maintainer.

## Independent adversarial review

Before a draft goes out, the author records their own review and obtains an independent review. In Kiro, start
a fresh chat with the `pr-reviewing` skill. In Claude Code or Codex, use a fresh `pr-reviewer` subagent.
Provide the requirement, final diff, round number and review instructions. Keep the author's rationale out of the
reviewer's context. Have it challenge correctness and security using the repository's
[review skill](../skills/pr-reviewing/SKILL.md) and the engineering skill's
[source](../skills/cloudformation-validate-development/references/source-code-rules.md) and
[test](../skills/cloudformation-validate-development/references/test-code-rules.md) references. The reviewer
reports findings and preserves the reviewed files. The author owns the fixes.

1. Review the entire change in round one. In later rounds, give the reviewer the delta since the last reviewed
   commit (or the changed content since that pass for files outside Git), findings reopened by name, and the
   disposition of earlier findings. Revisit a settled finding only when the delta breaks its fix or invalidates
   its recorded disposition. Explain what changed.
2. For each finding, identify the defect class and every instance observed. The author searches for other
   instances, fixes them or records why a specific instance remains. Before removing a mechanism introduced for
   a named defect or analyzer finding, keep it or demonstrate that its replacement still answers that finding.
   Check a pre-existing defect against the base with Git blame. Report it once, separately. It blocks only if
   the change makes it reachable or worse.
3. Record each reviewer pass on its own line in `code-review.md`, starting with `Round <n>:`. Identify the commit
   or delta, total findings, blocking and pre-existing counts, and dispositions. Keep this record current.
   Count one independent reviewer pass as one round.
4. Use three rounds by default. If blockers remain at round three, the reviewer asks the author to reconsider
   the approach. Record whether to keep, change or split the design. A further round requires a written reason
   in `code-review.md`. Proceed when the approach changed or when the change affects authentication, authorization, secret handling,
   deletion or rewriting of stored data, stored or wire formats, concurrency locking or ordering, or an interface
   used by other packages, services or teams. Stop after five rounds. If a further round lacks a qualifying
   reason or the cap is reached, take the open findings and reconsideration to the operator.
5. Add `Rounds to pass: <n>` for the first round without blockers, or `Rounds to pass: none` when review stops
   with blockers at its cap.

## Draft pull requests and completion

Prepare the GitHub PR title and description using the [repository PR template](../../.github/PULL_REQUEST_TEMPLATE.md)
and [contribution guidelines](../../CONTRIBUTING.md). The maintainer pushes the branch, publishes the PR,
marks it ready for review, requests reviewers and decides when to merge.

Further commits pushed to the PR's head branch update the same PR. When asked to follow the PR, check the
latest head's GitHub Actions results and review conversations. Report failed checks or outstanding feedback.

When the requested deliverable is a plan, design or report, link the files the maintainer should review.
For a code change, report the reviewed revision, checks run and outstanding findings.

## Processes and state

Set task-owned state roots explicitly in the same shell that launches the process. Resolve each root and refuse
to run if it equals or lies inside the operator's live state directory. An inherited environment variable or a
default-if-unset expression cannot establish ownership.

Start each long-running server or watcher in its own process group or platform equivalent, such as a job object.
Record the group ID, PID, command line and start time at launch. Before signaling anything, use a separate command
to verify the recorded identity and start time. Tear down the recorded group as a unit because a supervisor can
restart a child under a new PID or survive the session. If identity cannot be verified, or a process left the group,
report what remains running.

Only signal processes or groups you started and recorded. Never select them by name, pattern, port or state
directory, including with `pkill` or `killall`. Leave other workers' processes, shared daemons, gateways,
connections and state alone. If a task appears to require signaling, restarting, reaping or reconfiguring a
resource you did not create, or writing the operator's configuration or state, stop and report it.

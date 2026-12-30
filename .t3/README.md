# Run a cloudformation-validate task in T3 Code

Give `cloudformation-validate-task` one engineering task and an observable acceptance criterion. The planner
can split work into tracks when each can start from the same commit and owns a disjoint list of
repository-relative files. Up to three writers then work in parallel in separate Git worktrees. T3 captures
each additional writer's changes under the ignored `tmp/` directory in the lead writer's worktree. The
lead integrates them and handles dependencies and overlapping edits in its original thread.

## Install the workflow

On the machine running T3 Code, enable **Settings → Labs → Workflows**. The server needs Git and the matching
T3 CLI to resolve the base commit and look up worktrees. For a custom T3 home, set `T3CODE_HOME` on the server
so its child CLI connects to the same instance.

From the root of your trusted checkout, register the project once and copy the definition into the server's
watched directory. The commands below use `T3CODE_HOME`, defaulting to `$HOME/.t3`. If your server uses a
different workflows directory, set `workflow_dir` to that directory first. If the server's `T3CODE_WORKFLOWS`
override names a single file, add this definition to that file and preserve its other workflows.
[Workflow definition](workflows/cloudformation-validate-task.ts)

```sh
project=$(pwd -P)
t3 project add "$project"
workflow_dir=${workflow_dir:-"${T3CODE_HOME:-$HOME/.t3}/workflows"}
mkdir -p "$workflow_dir"
cp .t3/workflows/cloudformation-validate-task.ts "$workflow_dir/"
```

Open **Workflows → Definitions** and check that `cloudformation-validate-task` loaded. When upgrading with
unfinished runs, keep their version registered and install the higher version alongside it under a separate
`.ts` filename. New starts use the highest version. [T3 workflow guide](https://github.com/pingdotgg/t3code/blob/main/docs/user/workflows.md)

## Choose the models

In T3, select the model and options you want for each role in an ordinary project thread. Use Claude Fable or
Codex Astra for the planner. Choose different provider instances for implementation and review. Find the
thread IDs with `t3 thread list --project "$project"`.

Replace the sample thread IDs below. This saves each thread's native model selection
(`instanceId`, `model` and optional `options`) under the server's `cloudformation-validate/roles` key.
Each run records its selections before planning. Repeat this command to change the selections for future runs.
The command uses `jq`.

```sh
planner_thread='your-planner-thread-id'
implementer_thread='your-implementer-thread-id'
verifier_thread='your-verifier-thread-id'
reviewer_thread='your-reviewer-thread-id'

roles=$(jq -n \
  --argjson planner "$(t3 thread configure "$planner_thread" --json)" \
  --argjson implementer "$(t3 thread configure "$implementer_thread" --json)" \
  --argjson verifier "$(t3 thread configure "$verifier_thread" --json)" \
  --argjson reviewer "$(t3 thread configure "$reviewer_thread" --json)" \
  '{$planner, $implementer, $verifier, $reviewer}') &&
  t3 workflow store set cloudformation-validate/roles "$roles"
```

Additional writers use the implementer selection by default. To route them to other models, add an optional
`workers` array of native selections to the same role map. Each writer must use a different provider instance
from the reviewer. After the commands above, run

```sh
worker_thread='your-worker-thread-id'
worker=$(t3 thread configure "$worker_thread" --json) &&
  roles=$(jq -n --argjson roles "$roles" --argjson worker "$worker" '$roles + {workers: [$worker]}') &&
  t3 workflow store set cloudformation-validate/roles "$roles"
```

## Start and follow a run

From the registered checkout root, replace the task and run key below. The optional `baseRef` resolves locally
and defaults to `HEAD`. The new worktree starts with the committed contents of that revision. Set `base_ref`
to another local branch, tag or commit to choose a different starting point.

```sh
project=$(pwd -P)
task='Add a JSON output example to the CLI usage guide. Verify the command against a bundled template.'
base_ref='HEAD'
run_key='cli-json-example-1'

input=$(jq -n --arg project "$project" --arg task "$task" --arg baseRef "$base_ref" \
  '{$project, $task, $baseRef}') &&
  t3 workflow start cloudformation-validate-task --input "$input" --key "$run_key"
```

Starting again with the same key returns the same run. Use a new key for a new task or attempt.
Open the run in **Workflows** to inspect its steps and agent threads, or use the returned run ID with the CLI.

```sh
run_id='your-run-id'
t3 workflow show "$run_id" --json
```

Verification and adversarial review run concurrently against the same integrated change. Each assessor uses a
separate scratch directory. Both must pass on the same content fingerprint. The lead receives any required
corrections in its original thread and fresh assessors check the repair. A blocker or unresolved findings
after three rounds stop the run. Inspect the reason in `run.detail`.

For a paused run, inspect the failed step, correct the reported cause and run `t3 workflow resume "$run_id"`.

On completion, `run.result` contains the worktree path, base commit, assessed fingerprint, implementation summary and both
assessments. Inspect the changes in that worktree, then stage, commit and publish them yourself.
[T3 workflow skill](https://github.com/pingdotgg/t3code/blob/main/skills/t3-workflows/SKILL.md)

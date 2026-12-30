#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
SYNC_WORKFLOW="$SCRIPT_DIR/../../../.github/workflows/data-sync.yml"
ARCHITECTURE_SCRIPT="$SCRIPT_DIR/../rust-host-architecture.sh"
TEST_ROOT="$(mktemp -d)"
FAKE_BIN_DIR="$TEST_ROOT/bin"
ORIGINAL_PATH="$PATH"
trap 'rm -rf "$TEST_ROOT"' EXIT

mkdir -p "$FAKE_BIN_DIR"
cat > "$FAKE_BIN_DIR/rustc" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail

if [ "${1:-}" != "-vV" ]; then
    echo "unexpected rustc arguments: $*" >&2
    exit 2
fi

printf 'rustc 1.96.0 (test)\n'
if [ -n "${FAKE_RUST_HOST:-}" ]; then
    printf 'host: %s\n' "$FAKE_RUST_HOST"
fi
printf 'release: 1.96.0\n'
EOF
chmod +x "$FAKE_BIN_DIR/rustc"

assert_architecture() {
    local host_triple="$1"
    local expected_architecture="$2"
    local detected_architecture

    detected_architecture="$(FAKE_RUST_HOST="$host_triple" PATH="$FAKE_BIN_DIR:$ORIGINAL_PATH" bash "$ARCHITECTURE_SCRIPT")"
    if [ "$detected_architecture" != "$expected_architecture" ]; then
        echo "Expected $host_triple to map to $expected_architecture, found $detected_architecture" >&2
        exit 1
    fi
}

assert_failure() {
    local host_triple="$1"
    local expected_error="$2"
    local stdout_file="$TEST_ROOT/stdout"
    local stderr_file="$TEST_ROOT/stderr"

    if FAKE_RUST_HOST="$host_triple" PATH="$FAKE_BIN_DIR:$ORIGINAL_PATH" bash "$ARCHITECTURE_SCRIPT" > "$stdout_file" 2> "$stderr_file"; then
        echo "Expected architecture detection to fail for '$host_triple'" >&2
        exit 1
    fi
    if ! grep -Fq "$expected_error" "$stderr_file"; then
        echo "Expected error '$expected_error', found:" >&2
        cat "$stderr_file" >&2
        exit 1
    fi
}

assert_architecture "aarch64-pc-windows-msvc" "aarch64"
assert_architecture "aarch64-apple-darwin" "aarch64"
assert_architecture "x86_64-pc-windows-msvc" "x86_64"
assert_architecture "x86_64-unknown-linux-gnu" "x86_64"
assert_failure "powerpc64le-unknown-linux-gnu" "Error: unsupported Rust host architecture: powerpc64le-unknown-linux-gnu"
assert_failure "" "Error: rustc did not report a host target"

echo "Build architecture detection tests passed."

# Execute the workflow's actual steps against the same Git data used to produce the patch.
ruby -ryaml - "$SYNC_WORKFLOW" "$TEST_ROOT" <<'RUBY'
jobs = YAML.load_file(ARGV[0]).fetch("jobs")
%w[prepare create-candidate].each do |name|
  checkout = jobs.fetch(name).fetch("steps").find { |step| step["uses"].to_s.start_with?("actions/checkout@") }
  event_sha = '${{ github.sha }}'
  abort("#{name} must check out the workflow event commit") unless checkout.fetch("with", {}).fetch("ref", event_sha) == event_sha
end
steps = jobs.values.flat_map { |job| job.fetch("steps", []) }
patch = steps.find { |step| step.dig("with", "name") == "data-sync-patch" && step["uses"].to_s.start_with?("actions/upload-artifact@") }
abort("failed candidate jobs need the prepared patch throughout the rerun window") unless patch.dig("with", "retention-days") >= 30
build = YAML.load_file(File.join(File.dirname(ARGV[0]), "build-artifacts.yml"))
retention = build.fetch("env").fetch("ARTIFACT_RETENTION_DAYS")
abort("pinned builds need the 30-day rerun window") unless retention == "${{ inputs.source-ref != '' && 30 || 1 }}"
build.fetch("jobs").each_value do |job|
  job.fetch("steps", []).select { |step| step["uses"].to_s.start_with?("actions/upload-artifact@") }.each do |step|
    abort("expired build output: #{step.fetch("name")}") unless step.dig("with", "retention-days") == '${{ env.ARTIFACT_RETENTION_DAYS }}'
  end
end
%w[production generated package verify-data stable].each do |id|
  step = steps.find { |entry| entry["id"] == id } || abort("Missing Data Sync step #{id}")
  File.binwrite(File.join(ARGV[1], "#{id}.sh"), step.fetch("run"))
end
validation = YAML.load_file(File.join(File.dirname(ARGV[0]), "validate.yml"))
pin_check = validation.fetch("jobs").fetch("lint").fetch("steps").find { |step| step["name"] == "Verify production data source versions" }
File.binwrite(File.join(ARGV[1], "release-pins.sh"), pin_check.fetch("run"))
RUBY

source_repo="$TEST_ROOT/source"
git init --quiet "$source_repo"
cd "$source_repo"
manifest=src/data-source/generated/data/source_versions.json
report=src/data-source/generated/data/sync_pruning_report.json
snapshot=src/resources/expected/validation_reports2.json
mkdir -p "${manifest%/*}" "${snapshot%/*}"
jq -n '{
    cfn_lint_version: "https://github.com/aws-cloudformation/cfn-lint@1.63.0",
    aws_cli_version: "https://github.com/aws/aws-cli@2.44.0",
    resource_schema_version: "https://github.com/aws-cloudformation/resource-provider-enhanced-schemas@2026-01-01T00:00:00Z"
}' > "$TEST_ROOT/release-manifest.json"
cp "$TEST_ROOT/release-manifest.json" "$manifest"
(cd src && bash "$TEST_ROOT/release-pins.sh")
for field in aws_cli_version cfn_lint_version; do
    jq --arg field "$field" '.[$field] += "+git.abc123.dirty"' "$TEST_ROOT/release-manifest.json" > "$manifest"
    if (cd src && bash "$TEST_ROOT/release-pins.sh") > "$TEST_ROOT/pin-error" 2>&1; then
        echo "Expected production validation to reject a development revision for $field." >&2
        exit 1
    fi
done
cp "$TEST_ROOT/release-manifest.json" "$manifest"
echo '{}' > "$snapshot"
echo '{}' > "${snapshot%/*}/validation_reports1.json"
git add .
git -c user.name=Test -c user.email=test@example.invalid -c commit.gpgsign=false commit --quiet -m 'Baseline data'

export GITHUB_OUTPUT="$TEST_ROOT/output" GITHUB_STEP_SUMMARY="$TEST_ROOT/summary" RUNNER_TEMP="$TEST_ROOT"
git tag 1.2.3
mkdir -p .github/workflows
echo 'RUST_TOOLCHAIN=1.96.0' > .github/versions.env
git add .github/versions.env
git -c user.name=Test -c user.email=test@example.invalid -c commit.gpgsign=false commit --quiet -m 'Update build toolchain on main'
git update-ref refs/remotes/origin/main HEAD
cat > "$FAKE_BIN_DIR/gh" <<'EOF'
#!/usr/bin/env bash
set -eu
case "$1" in
    api) echo "$PUBLISHED_TAG" ;;
    workflow) echo "$*" >> "$DISPATCH_LOG" ;;
    *) exit 2 ;;
esac
EOF
chmod +x "$FAKE_BIN_DIR/gh"
export DISPATCH_LOG="$TEST_ROOT/dispatches"
check_routing() {
    : > "$GITHUB_OUTPUT"
    : > "$DISPATCH_LOG"
    GITHUB_REF="$1" GITHUB_REF_NAME="${1##*/}" GITHUB_REF_TYPE="$2" GITHUB_SHA="$(git rev-parse "$3")" \
        GITHUB_REPOSITORY=example/validator PUBLISHED_TAG="$4" PATH="$FAKE_BIN_DIR:$ORIGINAL_PATH" bash "$TEST_ROOT/production.sh"
}
check_routing refs/heads/main branch HEAD 1.2.3
test "$(<"$DISPATCH_LOG")" = 'workflow run data-sync.yml --repo example/validator --ref 1.2.3'
test ! -s "$GITHUB_OUTPUT"
check_routing refs/heads/main branch 1.2.3 1.2.3
test "$(<"$DISPATCH_LOG")" = 'workflow run data-sync.yml --repo example/validator --ref 1.2.3'
test ! -s "$GITHUB_OUTPUT"
check_routing refs/tags/1.2.3 tag 1.2.3 1.2.3
grep -Fx "base-sha=$(git rev-parse 1.2.3)" "$GITHUB_OUTPUT"
if check_routing refs/tags/1.2.3 tag HEAD 1.2.3 > "$TEST_ROOT/moved-tag"; then
    echo 'Expected a production tag pointing to a different commit than the workflow event to fail.' >&2
    exit 1
fi
grep -Fq 'Production tag 1.2.3 moved' "$TEST_ROOT/moved-tag"
test ! -s "$GITHUB_OUTPUT"
check_routing refs/heads/main branch HEAD 1.2.2
test ! -s "$DISPATCH_LOG"
test ! -s "$GITHUB_OUTPUT"
echo 'name: New workflow' > .github/workflows/example.yml
git add .github/workflows
git -c user.name=Test -c user.email=test@example.invalid -c commit.gpgsign=false commit --quiet -m 'Update workflow on main'
git update-ref refs/remotes/origin/main HEAD
check_routing refs/heads/main branch HEAD 1.2.3
test ! -s "$DISPATCH_LOG"
test ! -s "$GITHUB_OUTPUT"

check_generated() {
    : > "$GITHUB_OUTPUT"
    : > "$GITHUB_STEP_SUMMARY"
    bash "$TEST_ROOT/generated.sh"
    test "$(<"$GITHUB_OUTPUT")" = "$1"
}

check_generated ''
jq '.resource_schema_version = "https://github.com/aws-cloudformation/resource-provider-enhanced-schemas@2099-01-01T00:00:00Z"' \
    "$TEST_ROOT/release-manifest.json" > "$manifest"
check_generated 'has-changes=true'
grep -Fq "$manifest" "$GITHUB_STEP_SUMMARY"

# Include staged data, a new report, and a deleted snapshot; exclude staged release metadata.
echo 'excluded' > src/Cargo.toml
git add "$manifest" src/Cargo.toml
echo '{"pruned_mappings":[]}' > "$report"
rm "$snapshot"
bash "$TEST_ROOT/package.sh"
git clone --quiet --local "$source_repo" "$TEST_ROOT/candidate"
export BASE_SHA
BASE_SHA="$(git rev-parse HEAD)"
cd "$TEST_ROOT/candidate"
bash "$TEST_ROOT/verify-data.sh"
expected_paths="$(printf '%s\n' "$manifest" "$report" "$snapshot")"
test "$(git diff --cached --name-only)" = "$expected_paths"
for path in "$manifest" "$report"; do
    test "$(git rev-parse ":$path")" = "$(git -C "$source_repo" rev-parse ":$path")"
done
test ! -e "$snapshot"
git restore --source=HEAD --staged --worktree -- "$manifest" "$report" "$snapshot"
cd "$source_repo"
jq '.aws_cli_version = "unexpected"' "$manifest" > "$TEST_ROOT/changed-pins"
mv "$TEST_ROOT/changed-pins" "$manifest"
bash "$TEST_ROOT/package.sh"
if (cd "$TEST_ROOT/candidate" && bash "$TEST_ROOT/verify-data.sh") > "$TEST_ROOT/pin-error" 2>&1; then
    echo 'Expected changed tool pins to fail candidate verification.' >&2
    exit 1
fi
grep -Fq 'changed tool pins' "$TEST_ROOT/pin-error"
echo "Data Sync change detection and patch packaging tests passed."

export GITHUB_REPOSITORY=example/validator SYNC_RUN_ID=123 PR_NUMBER=17 BASE_BRANCH=release/1.2
export intent_base_tag=1.2.3 release_version=1.2.4 base_tag_commit artifact_source_commit PR_HEAD_COMMIT
base_tag_commit="$(printf '%040d' 1)"
artifact_source_commit="$(printf '%040d' 2)"
PR_HEAD_COMMIT="$(printf '%040d' 3)"
ruby -ryaml - "$SYNC_WORKFLOW" "$TEST_ROOT" <<'RUBY'
producer, output = ARGV
monitor = YAML.load_file(File.join(File.dirname(producer), "data-sync-release.yml"))
step = monitor.fetch("jobs").fetch("dispatch-release").fetch("steps").map { |entry| entry["run"] }.compact
function = step.filter_map { |script| script[/^verify_data_sync_provenance\(\) \{\n.*?^\}/m] }.fetch(0)
File.write(File.join(output, "provenance.sh"), "set -euo pipefail\n#{function}\nverify_data_sync_provenance\n")
outputs = { "prepare.outputs.base-tag" => "intent_base_tag", "create-candidate.outputs.release-version" => "release_version",
            "prepare.outputs.release-branch" => "BASE_BRANCH", "build-artifacts.outputs.pull-request-number" => "PR_NUMBER",
            "create-candidate.outputs.head-sha" => "artifact_source_commit", "build-artifacts.outputs.pull-request-head-sha" => "PR_HEAD_COMMIT" }
label = YAML.load_file(producer).fetch("jobs").fetch("record-provenance").fetch("name")
File.write(File.join(output, "job-name"), label.gsub(/\$\{\{ needs\.([^ ]+) \}\}/) { ENV.fetch(outputs.fetch($1)) })
RUBY
export TEST_ROOT
cat > "$FAKE_BIN_DIR/gh" <<'EOF_GH'
#!/usr/bin/env bash
set -eu
if [ "$*" = "api --paginate --slurp repos/$GITHUB_REPOSITORY/actions/runs/$SYNC_RUN_ID/jobs?filter=all&per_page=100" ]; then
    cat "$TEST_ROOT/jobs"
elif [ "$1 $2 $3 $4 $5 $6 $7 $8" = "run download $SYNC_RUN_ID --repo $GITHUB_REPOSITORY --name data-sync-provenance --dir" ]; then
    cp "$TEST_ROOT/legacy.json" "$9/data-sync-provenance.json"
else
    exit 2
fi
EOF_GH

recorded_job() {
    jq -cn --arg name "$1" --arg conclusion "$2" --argjson run_id "${3:-$SYNC_RUN_ID}" \
        --argjson run_attempt "${4:-1}" --arg head_sha "$base_tag_commit" \
        '{name:$name, conclusion:$conclusion, status:"completed", run_id:$run_id, run_attempt:$run_attempt, head_sha:$head_sha, id:$run_attempt}'
}

check_provenance() {
    local expected="$1"; shift
    printf '%s\n' "$@" | jq -s 'map({jobs:[.]})' > "$TEST_ROOT/jobs"
    if PATH="$FAKE_BIN_DIR:$ORIGINAL_PATH" bash "$TEST_ROOT/provenance.sh" > "$TEST_ROOT/provenance-result" 2>&1; then
        test "$expected" = success || { echo 'Unexpected release authorization' >&2; exit 1; }
    else
        test "$expected" = failure || { cat "$TEST_ROOT/provenance-result" >&2; exit 1; }
    fi
}

native_name="$(cat "$TEST_ROOT/job-name")"
legacy_job="$(recorded_job record-provenance success)"
check_provenance success "$(recorded_job "$native_name" success)" "$(recorded_job "$native_name" skipped "$SYNC_RUN_ID" 2)"
check_provenance failure "$legacy_job"
jq -n --arg base "$intent_base_tag" --arg version "$release_version" --arg branch "$BASE_BRANCH" \
    --arg pr "$PR_NUMBER" --arg source "$artifact_source_commit" --arg head "$PR_HEAD_COMMIT" \
    '{base_tag:$base,release_version:$version,release_branch:$branch,pr_number:$pr,candidate_commit:$source,pr_head_commit:$head}' > "$TEST_ROOT/legacy.json"
check_provenance success "$legacy_job"
check_provenance failure "$(recorded_job "${native_name% *} $base_tag_commit" success)"
check_provenance failure "$(recorded_job "$native_name" success 124)"
check_provenance failure "$(recorded_job "$native_name" success | jq --arg sha "$PR_HEAD_COMMIT" '.head_sha = $sha')"
check_provenance failure "$(recorded_job "$native_name" failure)"
check_provenance failure "$(recorded_job unrelated success)"
check_provenance failure "$(recorded_job "$native_name" success)" "$(recorded_job "${native_name% *} $base_tag_commit" success "$SYNC_RUN_ID" 2)"
jq '.pr_number = "19"' "$TEST_ROOT/legacy.json" > "$TEST_ROOT/mismatched.json"
mv "$TEST_ROOT/mismatched.json" "$TEST_ROOT/legacy.json"
check_provenance failure "$legacy_job"
echo 'Data Sync native and legacy provenance tests passed.'

# The dispatch revision on main can be shared by releases with different source refs.
ruby -ryaml - "$SYNC_WORKFLOW" "$TEST_ROOT" <<'RUBY'
workflows, output = File.dirname(ARGV[0]), ARGV[1]
monitor = YAML.load_file(File.join(workflows, "data-sync-release.yml"))
script = monitor.fetch("jobs").fetch("dispatch-release").fetch("steps").last.fetch("run")
selection = script[/^release_runs="\$\(\n.*?^\)"/m] || abort("Missing release history filter")
File.write(File.join(output, "release-history.sh"), "set -euo pipefail\nrelease_history=$(cat)\n#{selection}\necho \"$release_runs\"\n")
release = YAML.load_file(File.join(workflows, "release.yml"), aliases: true)
title = release.fetch("run-name")
release_steps = release.fetch("jobs").fetch("release").fetch("steps")
create_release = release_steps.find { |step| step["name"] == "Create GitHub Release" } || abort("Missing release creation step")
verify_draft = release_steps.find { |step| step["name"] == "Verify draft GitHub release artifacts" } || abort("Missing draft release verification step")
publish_release = release_steps.find { |step| step["name"] == "Publish the completed GitHub release" } || abort("Missing release publication step")
unless release_steps.index(create_release) < release_steps.index(verify_draft) && release_steps.index(verify_draft) < release_steps.index(publish_release)
  abort("draft assets must be verified after upload and before publication")
end
unless create_release.fetch("if") == verify_draft.fetch("if") && verify_draft.fetch("if") == publish_release.fetch("if")
  abort("draft verification and publication must use the release creation guard")
end
File.write(File.join(output, "verify-draft-release.sh"), verify_draft.fetch("run"))
tag_steps = release.fetch("jobs").fetch("version-and-tag").fetch("steps")
parity = tag_steps.find { |step| step["name"] == "Verify release workflows match main" }
push = tag_steps.find { |step| step["name"] == "Create and push release tags" }
abort("every tag push must verify workflow parity") unless parity.fetch("if") == push.fetch("if")
File.write(File.join(output, "workflow-parity.sh"), parity.fetch("run"))
File.write(File.join(output, "check-tags.sh"), tag_steps.find { |step| step["id"] == "check-tags" }.fetch("run"))
require "json"
runs = {"101" => ENV.fetch("PR_HEAD_COMMIT"), "102" => ENV.fetch("artifact_source_commit")}.map do |id, source|
  fields = {"inputs.tag" => ENV.fetch("release_version"), "inputs.source-branch || inputs.ref" => ENV.fetch("BASE_BRANCH"),
            "inputs.ref" => source, "github.actor" => "maintainer"}
  {id: id.to_i, display_title: title.gsub(/\$\{\{ (.*?) \}\}/) { fields.fetch($1) }, head_branch: "main",
   head_sha: ENV.fetch("base_tag_commit"), status: "completed", conclusion: "failure"}
end
File.write(File.join(output, "release-runs.json"), JSON.generate(runs))
RUBY
export MERGE_COMMIT="$PR_HEAD_COMMIT"
reviewed_run="$(jq -c '.[0]' "$TEST_ROOT/release-runs.json")"
other_run="$(jq -c '.[1]' "$TEST_ROOT/release-runs.json")"
legacy_run="$(jq '.id = 103 | .display_title |= split(" (ref ")[0]' <<< "$reviewed_run")"
matched_runs="$(printf '%s\n' "$reviewed_run" "$other_run" "$legacy_run" | jq -s '[{workflow_runs: .}]' | bash "$TEST_ROOT/release-history.sh")"
jq -e 'map(.id) == [101]' <<< "$matched_runs" >/dev/null

# Use Git's actual fast-forward and ancestry checks on an isolated local origin.
git init --bare --quiet "$TEST_ROOT/stable.git"
git remote add origin "$TEST_ROOT/stable.git"
git push --quiet origin "$BASE_SHA:refs/heads/main"
git tag 1.2.4 "$BASE_SHA"
export BASE_TAG=1.2.4 RELEASE_BRANCH=release/1.2 DATA_SYNC_BRANCH_PREFIX=automated/data-sync-
cat > "$FAKE_BIN_DIR/gh" <<'EOF_GH'
#!/usr/bin/env bash
set -eu
test "$1" = api
printf '[[]]\n'
EOF_GH
export GITHUB_RUN_ID=123
export PATH="$FAKE_BIN_DIR:$ORIGINAL_PATH"
set_release_branch() {
    git --git-dir="$TEST_ROOT/stable.git" update-ref "refs/heads/$RELEASE_BRANCH" "$1"
    : > "$GITHUB_OUTPUT"
}
set_release_branch "$(git rev-parse "$BASE_SHA^")"
bash "$TEST_ROOT/stable.sh"
grep -Fxq 'current=true' "$GITHUB_OUTPUT"
test "$(git --git-dir="$TEST_ROOT/stable.git" rev-parse "refs/heads/$RELEASE_BRANCH")" = "$BASE_SHA"

ahead="$(git -c user.name=Test -c user.email=test@example.invalid commit-tree "$BASE_SHA^{tree}" -p "$BASE_SHA" -m 'Pending reviewed patch')"
diverged="$(git -c user.name=Test -c user.email=test@example.invalid commit-tree "$BASE_SHA^{tree}" -p "$BASE_SHA^" -m 'Independent branch')"
git push --quiet origin "$ahead:refs/heads/fixture-ahead" "$diverged:refs/heads/fixture-diverged"
set_release_branch "$ahead"
bash "$TEST_ROOT/stable.sh" > "$TEST_ROOT/ahead.log" 2>&1
test ! -s "$GITHUB_OUTPUT"
grep -Fq 'is ahead of' "$TEST_ROOT/ahead.log"
set_release_branch "$diverged"
if bash "$TEST_ROOT/stable.sh" > "$TEST_ROOT/diverged.log" 2>&1; then
    echo 'Expected divergent stable release history to fail.' >&2
    exit 1
fi
test ! -s "$GITHUB_OUTPUT"
grep -Fq '::error::Could not advance' "$TEST_ROOT/diverged.log"
test "$(git --git-dir="$TEST_ROOT/stable.git" rev-parse "refs/heads/$RELEASE_BRANCH")" = "$diverged"
echo 'Data Sync source-bound release history and stable branch ancestry tests passed.'

export RELEASE_TAG="$BASE_TAG" GO_MODULE_TAG="src/bindings-go/go/v$BASE_TAG" WORKFLOW_SOURCE_SHA="$BASE_SHA"
: > "$GITHUB_OUTPUT"
bash "$TEST_ROOT/check-tags.sh"
grep -Fxq 'release-tag-missing=false' "$GITHUB_OUTPUT"
grep -Fxq 'go-tag-missing=true' "$GITHUB_OUTPUT"
grep -Fxq 'has-missing=true' "$GITHUB_OUTPUT"
bash "$TEST_ROOT/workflow-parity.sh"
git --git-dir="$TEST_ROOT/stable.git" update-ref refs/heads/main "$BASE_SHA^"
if bash "$TEST_ROOT/workflow-parity.sh" > "$TEST_ROOT/go-tag-recovery.log" 2>&1; then
    echo 'Expected Go tag recovery to reject different workflows on main.' >&2
    exit 1
fi
grep -Fq 'must contain the same workflow definitions' "$TEST_ROOT/go-tag-recovery.log"
git tag "$GO_MODULE_TAG" "$BASE_SHA"
: > "$GITHUB_OUTPUT"
bash "$TEST_ROOT/check-tags.sh"
grep -Fxq 'has-missing=false' "$GITHUB_OUTPUT"
echo 'Go module tag recovery workflow checks passed.'

release_workspace="$TEST_ROOT/release-workspace"
remote_release="$TEST_ROOT/remote-release"
mkdir -p "$release_workspace/release" "$remote_release"
printf 'expected binary\n' > "$release_workspace/release/cfn-validate-1.2.4-linux-x86_64"
printf 'expected signature\n' > "$release_workspace/release/cfn-validate-1.2.4-linux-x86_64.sig"
cp "$release_workspace"/release/* "$remote_release/"
cat > "$FAKE_BIN_DIR/gh" <<'EOF_GH'
#!/usr/bin/env bash
set -euo pipefail
if [ "$1 $2" = 'release view' ]; then
    if [ -n "${RELEASE_METADATA:-}" ]; then
        printf '%s\n' "$RELEASE_METADATA"
    else
        printf '%s\n' '{"isDraft":true,"isPrerelease":false,"tagName":"1.2.4"}'
    fi
elif [ "$1 $2" = 'release download' ]; then
    destination=''
    while [ "$#" -gt 0 ]; do
        if [ "$1" = '--dir' ]; then
            destination="$2"
            break
        fi
        shift
    done
    test -n "$destination"
    cp "$TEST_ROOT"/remote-release/* "$destination/"
else
    echo "unexpected gh invocation: $*" >&2
    exit 2
fi
EOF_GH
chmod +x "$FAKE_BIN_DIR/gh"
export GH_TOKEN=test RELEASE_TAG=1.2.4 RELEASE_KIND=production GITHUB_REPOSITORY=example/validator
export RUNNER_TEMP="$TEST_ROOT" TEST_ROOT
(
    cd "$release_workspace"
    PATH="$FAKE_BIN_DIR:$ORIGINAL_PATH" bash "$TEST_ROOT/verify-draft-release.sh"
)
rm "$remote_release/cfn-validate-1.2.4-linux-x86_64.sig"
if (cd "$release_workspace" && PATH="$FAKE_BIN_DIR:$ORIGINAL_PATH" bash "$TEST_ROOT/verify-draft-release.sh") \
    > "$TEST_ROOT/missing-release.log" 2>&1; then
    echo 'Expected a missing draft asset to block publication.' >&2
    exit 1
fi
grep -Fq 'Draft release artifact inventory does not match' "$TEST_ROOT/missing-release.log"
cp "$release_workspace/release/cfn-validate-1.2.4-linux-x86_64.sig" "$remote_release/"
export RELEASE_METADATA='{"isDraft":false,"isPrerelease":false,"tagName":"1.2.4"}'
if (cd "$release_workspace" && PATH="$FAKE_BIN_DIR:$ORIGINAL_PATH" bash "$TEST_ROOT/verify-draft-release.sh") \
    > "$TEST_ROOT/published-release.log" 2>&1; then
    echo 'Expected published metadata to block draft publication.' >&2
    exit 1
fi
unset RELEASE_METADATA
grep -Fq 'Draft GitHub release metadata does not match' "$TEST_ROOT/published-release.log"
printf 'stale\n' > "$remote_release/stale-asset"
if (cd "$release_workspace" && PATH="$FAKE_BIN_DIR:$ORIGINAL_PATH" bash "$TEST_ROOT/verify-draft-release.sh") \
    > "$TEST_ROOT/stale-release.log" 2>&1; then
    echo 'Expected stale draft assets to block publication.' >&2
    exit 1
fi
grep -Fq 'Draft release artifact inventory does not match' "$TEST_ROOT/stale-release.log"
rm "$remote_release/stale-asset"
printf 'unexpected binary\n' > "$remote_release/cfn-validate-1.2.4-linux-x86_64"
if (cd "$release_workspace" && PATH="$FAKE_BIN_DIR:$ORIGINAL_PATH" bash "$TEST_ROOT/verify-draft-release.sh") \
    > "$TEST_ROOT/mismatched-release.log" 2>&1; then
    echo 'Expected mismatched draft assets to block publication.' >&2
    exit 1
fi
grep -Fq 'differs from the assembled artifact' "$TEST_ROOT/mismatched-release.log"
echo 'Draft release inventory verification tests passed.'

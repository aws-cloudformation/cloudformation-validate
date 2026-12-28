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
steps = YAML.load_file(ARGV[0]).fetch("jobs").values.flat_map { |job| job.fetch("steps", []) }
%w[generated package verify-data].each do |id|
  step = steps.find { |entry| entry["id"] == id } || abort("Missing Data Sync step #{id}")
  File.binwrite(File.join(ARGV[1], "#{id}.sh"), step.fetch("run"))
end
RUBY

source_repo="$TEST_ROOT/source"
git init --quiet "$source_repo"
cd "$source_repo"
manifest=src/data-source/generated/data/source_versions.json
report=src/data-source/generated/data/sync_pruning_report.json
snapshot=src/resources/expected/validation_reports2.json
mkdir -p "${manifest%/*}" "${snapshot%/*}"
cp "$SCRIPT_DIR/../../../$manifest" "$manifest"
echo '{}' > "$snapshot"
echo '{}' > "${snapshot%/*}/validation_reports1.json"
git add .
git -c user.name=Test -c user.email=test@example.invalid -c commit.gpgsign=false commit --quiet -m 'Baseline data'

export GITHUB_OUTPUT="$TEST_ROOT/output" GITHUB_STEP_SUMMARY="$TEST_ROOT/summary" RUNNER_TEMP="$TEST_ROOT"
check_generated() {
    : > "$GITHUB_OUTPUT"
    : > "$GITHUB_STEP_SUMMARY"
    GITHUB_REF_TYPE="$1" bash "$TEST_ROOT/generated.sh"
    test "$(<"$GITHUB_OUTPUT")" = "$2"
}

check_generated tag ''
jq '.resource_schema_version = "https://github.com/aws-cloudformation/resource-provider-enhanced-schemas@2099-01-01T00:00:00Z"' \
    "$SCRIPT_DIR/../../../$manifest" > "$manifest"
check_generated branch ''
grep -Fq "$manifest" "$GITHUB_STEP_SUMMARY"
check_generated tag 'has-changes=true'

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

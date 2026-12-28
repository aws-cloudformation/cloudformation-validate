#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
SYNC_SCRIPTS="$SCRIPT_DIR/../../../.github/actions/data-sync"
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

schema_repository="$TEST_ROOT/schema-repository"
git init --quiet "$schema_repository"
generated_directory="$schema_repository/src/data-source/generated"
snapshot_directory="$schema_repository/src/resources/expected"
mkdir -p "$generated_directory/data" "$generated_directory/schema-validator" "$snapshot_directory"

echo '{}' > "$generated_directory/data/source_versions.json"
echo '{}' > "$generated_directory/schema-validator/compiled_schemas.json"
echo '1.2.3' > "$snapshot_directory/version.txt"
for index in 1 2; do echo '{}' > "$snapshot_directory/validation_reports$index.json"; done
touch "$schema_repository/src/Cargo.toml" "$schema_repository/src/Cargo.lock"
git -C "$schema_repository" add .
git -C "$schema_repository" -c user.name=Test -c user.email=test@example.invalid \
    -c commit.gpgsign=false commit --quiet -m 'Baseline generated outputs'

expect_schema_change_decision() {
    local expected="$1"
    local decision
    decision="$(cd "$schema_repository" && bash "$SYNC_SCRIPTS/detect-schema-changes.sh")"
    if [ "$decision" != "$expected" ]; then
        echo "Expected schema update decision $expected, found $decision." >&2
        exit 1
    fi
}

expect_schema_change_decision false
mkdir -p "$schema_repository/.github"
echo '{}' > "$schema_repository/.github/data-sync-release.json"
echo '1.2.4' > "$snapshot_directory/version.txt"
expect_schema_change_decision false
rm "$generated_directory/schema-validator/compiled_schemas.json"
expect_schema_change_decision true
git -C "$schema_repository" restore src/data-source/generated/schema-validator/compiled_schemas.json
for output in data/aws_cli_operation_catalog.json data/lambda_runtimes.json; do
    echo '{}' > "$generated_directory/$output"
    expect_schema_change_decision true
    rm "$generated_directory/$output"
done
expect_schema_change_decision false

echo '{"resource_schema_version":"updated"}' > "$generated_directory/data/source_versions.json"
expect_schema_change_decision true
git -C "$schema_repository" add src/data-source/generated/data/source_versions.json
expect_schema_change_decision true
echo '{"pruned_mappings":[]}' > "$generated_directory/data/sync_pruning_report.json"
rm "$snapshot_directory/validation_reports2.json"

(cd "$schema_repository" && RUNNER_TEMP="$TEST_ROOT" bash "$SYNC_SCRIPTS/package-changes.sh")

patch_repository="$TEST_ROOT/patch-repository"
git clone --quiet --local "$schema_repository" "$patch_repository"
git -C "$patch_repository" apply --index "$TEST_ROOT/data-sync.patch"
(cd "$patch_repository" && bash "$SYNC_SCRIPTS/detect-schema-changes.sh" | grep -qx true)
cmp "$generated_directory/data/source_versions.json" "$patch_repository/src/data-source/generated/data/source_versions.json"
cmp "$generated_directory/data/sync_pruning_report.json" "$patch_repository/src/data-source/generated/data/sync_pruning_report.json"
test ! -e "$patch_repository/src/resources/expected/validation_reports2.json"
test -f "$patch_repository/src/resources/expected/validation_reports1.json"

echo "Schema sync change detection and patch packaging tests passed."

cat > "$FAKE_BIN_DIR/git" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
case "$1" in
    ls-remote) if [ -n "$INITIAL_HEAD" ]; then printf '%s\trefs/heads/release/1.2\n' "$INITIAL_HEAD"; fi ;;
    fetch) exit 0 ;;
    rev-parse) printf '%s\n' "$FETCHED_HEAD" ;;
    merge-base) [ "$2" = --is-ancestor ] && [ "$3" = "$FETCHED_HEAD" ] && [ "$4" = production ] || exit 2
                exit "$ANCESTRY_STATUS" ;;
    *) exit 2 ;;
esac
EOF
chmod +x "$FAKE_BIN_DIR/git"

expect_release_branch_state() {
    local initial="$1" fetched="$2" ancestry="$3" expected="$4"
    local state
    state="$(INITIAL_HEAD="$initial" FETCHED_HEAD="$fetched" ANCESTRY_STATUS="$ancestry" PATH="$FAKE_BIN_DIR:$ORIGINAL_PATH" \
        bash "$SYNC_SCRIPTS/schema-release-branch.sh" release/1.2 production)"
    if [ "$state" != "$expected" ]; then
        echo "Expected $expected for release branch at '${initial:-missing}' and fetched head '$fetched', found $state." >&2
        exit 1
    fi
}

expect_release_branch_state '' '' 0 absent
expect_release_branch_state production production 0 current
expect_release_branch_state predecessor production 0 current
expect_release_branch_state predecessor predecessor 0 behind
expect_release_branch_state successor successor 1 blocked

if INITIAL_HEAD=other FETCHED_HEAD=other ANCESTRY_STATUS=2 PATH="$FAKE_BIN_DIR:$ORIGINAL_PATH" \
    bash "$SYNC_SCRIPTS/schema-release-branch.sh" release/1.2 production; then
    echo 'Expected a failed ancestry query to stop release branch selection.' >&2
    exit 1
fi

echo "Schema release branch checks passed."

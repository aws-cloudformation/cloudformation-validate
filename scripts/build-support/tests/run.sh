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
mkdir -p "$generated_directory/data" "$generated_directory/schema-validator"

cat > "$FAKE_BIN_DIR/git" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [ "$1" = show ] && [ "$2" = HEAD:src/data-source/generated/data/aws_cli_operation_catalog.json ]; then
    cat "$BASE_CATALOG"
else
    exec "$REAL_GIT" "$@"
fi
EOF
chmod +x "$FAKE_BIN_DIR/git"
base_catalog="$TEST_ROOT/base-catalog.json"
catalog="$generated_directory/data/aws_cli_operation_catalog.json"
cat > "$base_catalog" <<'EOF'
{
    "format_version": 1,
    "source": {"provider_schemas_sha256": "a", "compiled_schemas_sha256": "b", "verified_mapping_schemas_sha256": "v"},
    "adapters": []
}
EOF

expect_schema_change_decision() {
    local expected="$1"
    local decision
    decision="$(cd "$schema_repository" && REAL_GIT="$(command -v git)" BASE_CATALOG="$base_catalog" \
        PATH="$FAKE_BIN_DIR:$ORIGINAL_PATH" bash "$SYNC_SCRIPTS/detect-schema-changes.sh")"
    if [ "$decision" != "$expected" ]; then
        echo "Expected schema update decision $expected, found $decision." >&2
        exit 1
    fi
}

expect_schema_change_decision false
echo '{}' > "$generated_directory/data/sync_pruning_report.json"
expect_schema_change_decision false
echo '{"resource_schema_version":"2026-12-28T00:00:00Z"}' > "$generated_directory/data/source_versions.json"
expect_schema_change_decision false
jq '.source |= (.provider_schemas_sha256 = "c" | .compiled_schemas_sha256 = "d" | del(.verified_mapping_schemas_sha256))' \
    "$base_catalog" > "$catalog"
expect_schema_change_decision false
jq '.adapters = [{"operation":"CreateBucket"}]' "$base_catalog" > "$catalog"
expect_schema_change_decision true
rm "$catalog"
echo '{}' > "$generated_directory/schema-validator/compiled_schemas.json"
expect_schema_change_decision true

echo "Schema sync change detection tests passed."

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

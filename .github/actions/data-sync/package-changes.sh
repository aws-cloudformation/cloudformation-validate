#!/usr/bin/env bash
set -euo pipefail
git add -A -- \
  .github/data-sync-release.json \
  src/Cargo.toml \
  src/Cargo.lock \
  src/data-source/generated \
  src/resources/expected/version.txt \
  'src/resources/expected/validation_reports*.json'
changed_paths="$RUNNER_TEMP/data-sync-paths"
git status --porcelain=v1 -z --no-renames --untracked-files=all > "$changed_paths"
while IFS= read -r -d '' entry; do
  changed_path="${entry:3}"
  case "$changed_path" in
    .github/data-sync-release.json|\
    src/Cargo.toml|\
    src/Cargo.lock|\
    src/data-source/generated/data/aws_cli_operation_catalog.json|\
    src/data-source/generated/data/getatt_attributes.json|\
    src/data-source/generated/data/known_resource_types.json|\
    src/data-source/generated/data/lambda_runtimes.json|\
    src/data-source/generated/data/primary_identifiers.json|\
    src/data-source/generated/data/region_resource_types.json|\
    src/data-source/generated/data/resource_lifecycle.json|\
    src/data-source/generated/data/schema_metadata.json|\
    src/data-source/generated/data/sync_pruning_report.json|\
    src/data-source/generated/data/source_versions.json|\
    src/data-source/generated/schema-validator/compiled_schemas.json|\
    src/data-source/generated/schema-validator/ref_types.json|\
    src/resources/expected/version.txt|\
    src/resources/expected/validation_reports*.json)
      ;;
    *)
      echo "::error::Data synchronization changed an unapproved path: $changed_path"
      exit 1
      ;;
  esac
done < "$changed_paths"

git diff --cached --no-renames --binary --full-index > "$RUNNER_TEMP/data-sync.patch"
if [ ! -s "$RUNNER_TEMP/data-sync.patch" ]; then
  echo '::error::The generated change set is unexpectedly empty.'
  exit 1
fi
git diff --cached --check

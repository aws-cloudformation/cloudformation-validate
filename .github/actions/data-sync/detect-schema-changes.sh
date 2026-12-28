#!/usr/bin/env bash
set -euo pipefail

catalog='src/data-source/generated/data/aws_cli_operation_catalog.json'
# The caller has verified the tool pins. A new provider publication timestamp
# and pruning report can accompany an otherwise unchanged schema release.
generated_changes="$(git status --porcelain=v1 -- src/data-source/generated \
    ":(exclude)$catalog" \
    ':(exclude)src/data-source/generated/data/source_versions.json' \
    ':(exclude)src/data-source/generated/data/sync_pruning_report.json')"
if [ -n "$generated_changes" ]; then
    echo true
    exit 0
fi

catalog_changes="$(git status --porcelain=v1 -- "$catalog")"
if [ -z "$catalog_changes" ]; then
    echo false
    exit 0
fi

# Provider descriptions and other inputs can change the byte digests even
# when every operation and mapping remains identical.
git show "HEAD:$catalog" | jq --slurpfile updated "$catalog" '
    def without_digests:
        del(.source.provider_schemas_sha256, .source.compiled_schemas_sha256, .source.verified_mapping_schemas_sha256);
    without_digests != ($updated[0] | without_digests)
'

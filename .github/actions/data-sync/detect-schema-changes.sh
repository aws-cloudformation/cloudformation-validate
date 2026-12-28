#!/usr/bin/env bash
set -euo pipefail

# The pruning report can first appear on an otherwise unchanged release.
generated_changes="$(git status --porcelain=v1 -- src/data-source/generated \
    ':(exclude)src/data-source/generated/data/sync_pruning_report.json')"
if [ -n "$generated_changes" ]; then
    echo 'has-changes=true' >> "$GITHUB_OUTPUT"
else
    echo 'has-changes=false' >> "$GITHUB_OUTPUT"
    echo 'All generated validation data is already current.'
fi

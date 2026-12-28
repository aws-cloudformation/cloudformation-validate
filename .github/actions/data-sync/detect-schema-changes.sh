#!/usr/bin/env bash
set -euo pipefail

generated_changes="$(git status --porcelain=v1 --untracked-files=all -- src/data-source/generated)"
if [ -n "$generated_changes" ]; then
    echo true
else
    echo false
fi

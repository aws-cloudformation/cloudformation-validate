#!/usr/bin/env bash
set -euo pipefail
``branch_ref="refs/heads/$1"
production_commit="$2"
branch_info="$(git ls-remote --heads origin "$branch_ref")"
if [ -z "$branch_info" ]; then
    echo absent
    exit 0
fi
read -r branch_commit _ <<< "$branch_info"
if [ "$branch_commit" = "$production_commit" ]; then
    echo current
    exit 0
fi

# The remote can advance after the runner's initial checkout.
git fetch --quiet --no-tags origin "$branch_ref"
branch_commit="$(git rev-parse 'FETCH_HEAD^{commit}')"
if [ "$branch_commit" = "$production_commit" ]; then
    echo current
elif git merge-base --is-ancestor "$branch_commit" "$production_commit"; then
    echo behind
else
    comparison_status=$?
    if [ "$comparison_status" -ne 1 ]; then exit "$comparison_status"; fi
    echo blocked
fi

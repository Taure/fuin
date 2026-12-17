#!/usr/bin/env bash
set -euo pipefail

commit=66e31c515528f7e69c4ad440fcedb733f4b0bf33
base="https://raw.githubusercontent.com/mlswg/mls-implementations/${commit}/test-vectors"
dir="${FUIN_VECTORS:-.vectors}"

names=(
    crypto-basics
    deserialization
    key-schedule
    message-protection
    messages
    passive-client-handling-commit
    passive-client-random
    passive-client-welcome
    psk_secret
    secret-tree
    transcript-hashes
    tree-math
    tree-operations
    tree-validation
    treekem
    welcome
)

mkdir -p "$dir"
if [ "$(cat "$dir/COMMIT" 2>/dev/null)" = "$commit" ]; then
    exit 0
fi
for name in "${names[@]}"; do
    curl --fail --silent --show-error --location --retry 3 \
        --output "$dir/$name.json" "$base/$name.json"
done
echo "$commit" > "$dir/COMMIT"

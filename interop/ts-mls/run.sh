#!/usr/bin/env bash
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
image="node:24-alpine@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f"
user="$(id -u):$(id -g)"

names=(
    ""
    MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519
    MLS_128_DHKEMP256_AES128GCM_SHA256_P256
    MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519
    MLS_256_DHKEMX448_AES256GCM_SHA512_Ed448
    MLS_256_DHKEMP521_AES256GCM_SHA512_P521
    MLS_256_DHKEMX448_CHACHA20POLY1305_SHA512_Ed448
    MLS_256_DHKEMP384_AES256GCM_SHA384_P384
)

if [ "$#" -gt 0 ]; then suites=("$@"); else suites=(1 2 3 4 5 6 7); fi

(cd "$root" && rebar3 compile)

# The only step with network access. It runs no package code: install scripts
# are off, and what it fetches is checked against package-lock.json.
docker run --rm -u "$user" -e npm_config_cache=/tmp/npm -v "$here":/w -w /w "$image" \
    npm ci --ignore-scripts --no-audit --no-fund

failed=0
for id in "${suites[@]}"; do
    name=${names[$id]:-}
    if [ -z "$name" ]; then
        echo "suite $id: unknown"
        failed=1
        continue
    fi
    dir="$here/run/$id"
    rm -rf "$dir"
    mkdir -p "$dir"

    docker run --rm --network none -u "$user" -v "$here":/w:ro -v "$dir":/x -w /w "$image" \
        node interop.mjs "$name" /x >"$dir/ts-mls.log" 2>&1 &
    theirs=$!
    ours=0
    ERL_LIBS="$root/_build/default/lib" escript "$here/interop.escript" "$id" "$dir" \
        >"$dir/fuin.log" 2>&1 || ours=$?
    other=0
    wait "$theirs" || other=$?

    if [ "$ours" -eq 0 ] && [ "$other" -eq 0 ]; then
        echo "suite $id $name: ok"
    else
        echo "suite $id $name: FAILED (fuin $ours, ts-mls $other)"
        cat "$dir/fuin.log" "$dir/ts-mls.log"
        failed=1
    fi
done
exit "$failed"

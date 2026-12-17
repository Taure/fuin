#!/usr/bin/env bash
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
node_image="node:24-alpine@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f"
erlang_image="erlang:29.1.3-alpine@sha256:3dafa493351d5cb1dba578c0b49219902a665c56e0b4a86ea6b08779902b1a5d"
user="$(id -u):$(id -g)"
tag="fuin-interop-$$"

# Both halves run like this and meet in a volume. Nothing on the host reads
# or writes that volume: a file planted there by a package must not be able
# to point the host at one of its own.
sandbox=(
    --rm --init --network none --read-only --tmpfs /tmp
    --cap-drop ALL --security-opt no-new-privileges
    --pids-limit 512 --memory 1g -u "$user"
    -v "$here":/w:ro -v "$tag":/x -w /w
)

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

clean() {
    docker rm -f "$tag-ts-mls" "$tag-fuin" >/dev/null 2>&1 || true
    docker volume rm -f "$tag" >/dev/null 2>&1 || true
}
trap clean EXIT

(cd "$root" && rebar3 compile)

# The only step with network access. It runs no package code: install scripts
# are off, and what it fetches is checked against package-lock.json.
docker run --rm -u "$user" -e npm_config_cache=/tmp/npm -v "$here":/w -w /w "$node_image" \
    npm ci --ignore-scripts --no-audit --no-fund

failed=0
for id in "${suites[@]}"; do
    case $id in
        [1-7]) ;;
        *)
            echo "suite $id: unknown"
            failed=1
            continue
            ;;
    esac
    name=${names[$id]}
    logs="$here/run/$id"
    rm -rf "$logs"
    mkdir -p "$logs"

    clean
    docker volume create "$tag" >/dev/null
    docker run --rm -v "$tag":/x "$node_image" chown "$user" /x

    timeout -k 10 300 docker run --name "$tag-ts-mls" "${sandbox[@]}" "$node_image" \
        node interop.mjs "$name" /x >"$logs/ts-mls.log" 2>&1 &
    theirs=$!
    ours=0
    timeout -k 10 300 docker run --name "$tag-fuin" "${sandbox[@]}" \
        -e ERL_LIBS=/lib -e HOME=/tmp \
        -v "$root/_build/default/lib/fuin/ebin":/lib/fuin/ebin:ro "$erlang_image" \
        escript interop.escript "$id" /x >"$logs/fuin.log" 2>&1 || ours=$?
    other=0
    wait "$theirs" || other=$?

    if [ "$ours" -eq 0 ] && [ "$other" -eq 0 ]; then
        echo "suite $id $name: ok"
    else
        echo "suite $id $name: FAILED (fuin $ours, ts-mls $other)"
        # Package output is not to be trusted with the terminal or with
        # workflow commands, which start a line.
        LC_ALL=C sed -e 's/[^[:print:]\t]/?/g' -e 's/^/  | /' "$logs/fuin.log" "$logs/ts-mls.log"
        failed=1
    fi
done
exit "$failed"

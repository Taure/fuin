#!/usr/bin/env bash
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
erlang_image="erlang:29.1.3-alpine@sha256:3dafa493351d5cb1dba578c0b49219902a665c56e0b4a86ea6b08779902b1a5d"
user="$(id -u):$(id -g)"
tag="fuin-mlswg-$$"
out="$here/run"

# The runner is the working group's code and what it pulls in. It runs with
# no way out but a network that holds fuin and nothing else, and no file of
# the host that it can write. What it prints is read as JSON and shown with
# everything but printable ASCII taken out.
sandbox=(
    --network "$tag" --read-only
    --cap-drop ALL --security-opt no-new-privileges
    --pids-limit 512 --memory 1g
)

clean() {
    docker rm -f "$tag-runner" "$tag-fuin" >/dev/null 2>&1 || true
    docker network rm "$tag" >/dev/null 2>&1 || true
}
trap clean EXIT

shown() {
    LC_ALL=C sed -e 's/[^[:print:]\t]/?/g' -e 's/^/  | /'
}

"$here/fetch.sh"
runner="fuin-mlswg-runner:$(cat "$here/upstream/COMMIT")"

mkdir -p "$here/_checkouts"
ln -sfn ../../.. "$here/_checkouts/fuin"
(cd "$here" && rebar3 compile)

# The only step with network access: the Go modules are checked against
# go.sum, the two code generators against the Go checksum database.
docker build --quiet -f "$here/Dockerfile.runner" -t "$runner" "$here" >/dev/null

rm -rf "$out"
mkdir -p "$out/configs"
"$here/scenarios.escript" configs "$here/upstream/interop/configs" "$out/configs"
cp "$here"/configs/*.json "$out/configs/"

docker network create --internal "$tag" >/dev/null
docker run -d --name "$tag-fuin" --network-alias fuin "${sandbox[@]}" --init --tmpfs /tmp \
    -u "$user" -e HOME=/tmp -v "$here/_build/default":/b:ro "$erlang_image" \
    sh -c 'exec erl -noshell -pa /b/lib/*/ebin /b/checkouts/*/ebin \
        -eval "{ok, _} = application:ensure_all_started(fuin_harness), io:format(\"ready~n\")"' \
    >/dev/null

ready=0
for _ in $(seq 1 60); do
    if docker logs "$tag-fuin" 2>/dev/null | grep -q '^ready$'; then
        ready=1
        break
    fi
    sleep 0.5
done
if [ "$ready" -ne 1 ]; then
    echo "fuin did not start"
    docker logs "$tag-fuin" 2>&1 | shown
    exit 1
fi

# Seven suites, with the handshake in the open and encrypted.
runs=14
failed=0
for config in "$out"/configs/*.json; do
    name=$(basename "$config" .json)
    code=0
    timeout -k 10 600 docker run --rm --name "$tag-runner" "${sandbox[@]}" \
        -v "$out/configs":/configs:ro "$runner" \
        -client fuin:50051 -config "/configs/$name.json" \
        >"$out/$name.result" 2>"$out/$name.log" || code=$?
    checked=0
    summary=$("$here/scenarios.escript" check "$config" "$out/$name.result" "$runs" 2>&1) || checked=$?
    if [ "$code" -eq 0 ] && [ "$checked" -eq 0 ]; then
        echo "$name: ok, $summary"
    else
        echo "$name: FAILED (runner $code, check $checked)"
        printf '%s\n' "$summary" | shown
        shown <"$out/$name.log"
        failed=1
    fi
done
if [ "$failed" -ne 0 ]; then
    docker logs "$tag-fuin" 2>&1 | tail -n 50 | shown
fi
exit "$failed"

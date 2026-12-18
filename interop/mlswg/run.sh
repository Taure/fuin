#!/usr/bin/env bash
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
erlang_image="erlang:29.1.3-alpine@sha256:3dafa493351d5cb1dba578c0b49219902a665c56e0b4a86ea6b08779902b1a5d"
user="$(id -u):$(id -g)"
tag="fuin-mlswg-$$"
out="$here/run"

# With no argument every member is fuin, on all seven suites. With the name
# of another implementation the runner gets both clients and hands the
# members of each scenario to them in every way, on the suites that one has.
# The scenario in drawn/ it hands out one way.
peer=${1:-}
case $peer in
    "")
        clients=(-client fuin:50051)
        suites=(0)
        every=(1 2 3 4 5 6 7)
        turn=0
        ;;
    openmls)
        clients=(-client fuin:50051 -client openmls:50051)
        suites=(1 2 3)
        every=(1 2 3)
        turn=0
        built=(Dockerfile.openmls)
        ;;
    mls-rs)
        clients=(-client fuin:50051 -client mls-rs:50051)
        suites=(1 2 3 4 5 6 7)
        every=(1 2 3 4 5 6 7)
        turn=3
        built=(Dockerfile.mls-rs mls-rs.Cargo.lock)
        ;;
    *)
        echo "usage: run.sh [openmls | mls-rs]" >&2
        exit 2
        ;;
esac

# The scenario in drawn/ takes most of the time of a run. With
# FUIN_DRAWN_SUITE set to a number it runs on one suite and not on each: the
# one at that place among the suites of the run, counted round. Against
# mls-rs the count starts three on, so that one number gives the run with
# fuin alone and the one with mls-rs two suites.
drawn_on=("${suites[@]}")
if [[ ${FUIN_DRAWN_SUITE:-} =~ ^[0-9]{1,9}$ ]]; then
    drawn_on=("${every[$(((10#$FUIN_DRAWN_SUITE + turn) % ${#every[@]}))]}")
    echo "the scenario that is drawn runs on suite ${drawn_on[0]} only"
elif [ -n "${FUIN_DRAWN_SUITE:-}" ]; then
    echo "FUIN_DRAWN_SUITE is not a number" >&2
    exit 2
fi

# The runner is the working group's code and what it pulls in, and the other
# implementation is its own. Each runs with no way out but a network that
# holds the containers of the run and nothing else, and no file of the host
# that it can write. What the runner prints is kept to 64 MB, read as JSON,
# and shown with everything but printable ASCII taken out.
sandbox=(
    --network "$tag" --read-only
    --cap-drop ALL --security-opt no-new-privileges
    --pids-limit 512 --memory 1g
    --log-opt max-size=10m --log-opt max-file=1
)

clean() {
    docker rm -f "$tag-runner" "$tag-fuin" "$tag-peer" >/dev/null 2>&1 || true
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

# Built with network access: the Go modules are checked against go.sum, the
# two code generators against the Go checksum database. No code of theirs
# runs in the build.
docker build --quiet -f "$here/Dockerfile.runner" -t "$runner" "$here" >/dev/null

# The other implementation is built in a container too, from a commit its
# Dockerfile names, with no file of the host in the build. Its sources are
# fetched with network access and compiled without, since compiling runs code
# of every crate it depends on.
if [ -n "$peer" ]; then
    image="fuin-mlswg-$peer:$(cat "${built[@]/#/$here/peers/}" | sha256sum | cut -c1-12)"
    docker build --quiet -f "$here/peers/Dockerfile.$peer" -t "$image" "$here/peers" >/dev/null
fi

rm -rf "$out"
mkdir -p "$out/configs" "$out/drawn"
"$here/scenarios.escript" configs "$here/upstream/interop/configs" "$out/configs" "$out/drawn"
cp "$here"/configs/*.json "$out/configs/"

docker network create --internal \
    -o com.docker.network.bridge.gateway_mode_ipv4=isolated "$tag" >/dev/null
docker run -d --name "$tag-fuin" --network-alias fuin "${sandbox[@]}" --init --tmpfs /tmp \
    -u "$user" -e HOME=/tmp -e ERL_CRASH_DUMP_BYTES=0 \
    -v "$here/_build/default":/b:ro "$erlang_image" \
    sh -c 'exec erl -noshell -pa /b/lib/*/ebin /b/checkouts/*/ebin \
        -fuin_harness ip "{0,0,0,0}" \
        -eval "{ok, _} = application:ensure_all_started(fuin_harness), io:format(\"ready~n\")"' \
    >/dev/null

ready=0
for _ in $(seq 1 60); do
    logs=$(docker logs "$tag-fuin" 2>/dev/null || true)
    if grep -q '^ready$' <<<"$logs"; then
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
if [ -n "$peer" ]; then
    docker run -d --name "$tag-peer" --network-alias "$peer" "${sandbox[@]}" --init "$image" \
        >/dev/null
    sleep 1
    if [ "$(docker inspect -f '{{.State.Running}}' "$tag-peer" 2>/dev/null)" != true ]; then
        echo "$peer did not start"
        docker logs "$tag-peer" 2>&1 | tail -c 20000 | shown
        exit 1
    fi
fi

runs=()
for suite in "${suites[@]}"; do
    for config in "$out"/configs/*.json; do
        runs+=("$suite $config")
    done
done
for suite in "${drawn_on[@]}"; do
    for config in "$out"/drawn/*.json; do
        runs+=("$suite $config")
    done
done

failed=0
for entry in "${runs[@]}"; do
    suite=${entry%% *}
    config=${entry#* }
    # Suite 0 is all of them to the runner.
    if [ "$suite" -eq 0 ]; then count=7; else count=1; fi
    name=$(basename "$config" .json)
    run="$name${peer:+.$peer.$suite}"
    # A scenario in drawn/ has hundreds of members. The runner hands them
    # to the clients one way, which it draws, and is given longer: some
    # three times what the slowest suite takes on a GitHub runner, and
    # less than the job there gets.
    ways=all
    drawn=()
    limit=240
    if [ "$(dirname "$config")" = "$out/drawn" ]; then
        ways=drawn
        drawn=(-random)
        limit=$((960 + count * 240))
    fi
    code=0
    (
        ulimit -f 65536
        exec timeout -k 10 "$limit" docker run --rm --name "$tag-runner" "${sandbox[@]}" \
            -v "$(dirname "$config")":/configs:ro "$runner" \
            "${clients[@]}" ${drawn[@]+"${drawn[@]}"} -suite "$suite" \
            -config "/configs/$name.json"
    ) >"$out/$run.result" 2>"$out/$run.log" || code=$?
    docker rm -f "$tag-runner" >/dev/null 2>&1 || true
    checked=0
    # The runner ends with 1 when a run stopped, and some must: the check
    # is given how it ended and says whether that is right.
    summary=$(timeout -k 10 300 "$here/scenarios.escript" check "$config" "$out/$run.result" \
        "$suite" "$((${#clients[@]} / 2))" "$code" "$ways" 2>&1) || checked=$?
    if [ "$checked" -eq 0 ]; then
        echo "$run: ok, $summary"
    else
        echo "$run: FAILED (runner $code, check $checked)"
        head -n 100 <<<"$summary" | shown
        tail -c 20000 "$out/$run.log" | shown
        failed=1
    fi
    # The runner waits for a client for as long as it is let. One that
    # has gone would cost every run left its full time.
    if [ "$code" -eq 124 ] || [ "$code" -eq 137 ]; then
        echo "the runner ran out of time, the runs left are not made"
        break
    fi
done
if [ "$failed" -ne 0 ]; then
    docker logs "$tag-fuin" 2>&1 | tail -c 20000 | shown
    if [ -n "$peer" ]; then
        docker logs "$tag-peer" 2>&1 | tail -c 20000 | shown
    fi
fi
exit "$failed"

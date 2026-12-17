#!/usr/bin/env bash
# Makes the lock file of mls-rs again, at the commit and in the image that
# Dockerfile.mls-rs names, and shows how it differs from the one kept here.
# Nothing is written: to take the new one, run it with `write`.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
tag="fuin-mlswg-mls-rs-lock-$$"
trap 'docker image rm "$tag" >/dev/null 2>&1 || true' EXIT

docker build --quiet --target lock -f "$here/Dockerfile.mls-rs" -t "$tag" "$here" >/dev/null
made=$(docker run --rm --network none --read-only --cap-drop ALL "$tag" cat Cargo.lock)
case ${1:-} in
    "")
        diff -u "$here/mls-rs.Cargo.lock" <(printf '%s\n' "$made") && echo "the same"
        ;;
    write)
        if LC_ALL=C grep -q '[^[:print:][:space:]]' <<<"$made"; then
            echo "not text" >&2
            exit 1
        fi
        printf '%s\n' "$made" >"$here/mls-rs.Cargo.lock"
        ;;
    *)
        echo "usage: lock.sh [write]" >&2
        exit 2
        ;;
esac

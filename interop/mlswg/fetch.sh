#!/usr/bin/env bash
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
commit=66e31c515528f7e69c4ad440fcedb733f4b0bf33
base="https://raw.githubusercontent.com/mlswg/mls-implementations/${commit}"
dir="$here/upstream"

files=(
    interop/proto/mls_client.proto
    interop/test-runner/main.go
    interop/configs/welcome_join.json
    interop/configs/application.json
    interop/configs/commit.json
    interop/configs/external_join.json
    interop/configs/external_proposals.json
    interop/configs/deep_random.json
)

verify() {
    (cd "$dir" && sha256sum --check --strict --quiet) <<'SUMS'
33af7dce205df83470f420b396541f42874c9bcc73b1cb16fb75899cf1e4c096  interop/proto/mls_client.proto
cee09ee01cd33733fa8ef2a3c659150ea315f09afa9920c30110b24e42ef3ea2  interop/test-runner/main.go
6cfa12e2b82fa7f420f388ef94fe7d466d1d46a63d3732e6be85353e31fc91cd  interop/configs/welcome_join.json
215b02fb29750b4217384b8007a45cd11f3ba7ba0f645e1c652e958188d72136  interop/configs/application.json
3332dd1238a9e9aa5f6dea7cefa3193a8b66a858f56dcf59d759bce619b55a2b  interop/configs/commit.json
ef36e599a4929154f18d5188de9f419cd7255c7925c66e31113f95e460f96ff5  interop/configs/external_join.json
9bedfb1924abc167eca877e36e4127d21eb5ada50d7d2f12b777cae0922906ae  interop/configs/external_proposals.json
83b2dd1ddebecf7beeddc1dd71042d7acaf273ea00a13960d152bbed390221bf  interop/configs/deep_random.json
SUMS
}

if [ "$(cat "$dir/COMMIT" 2>/dev/null)" = "$commit" ] && verify >/dev/null 2>&1; then
    exit 0
fi
for file in "${files[@]}"; do
    mkdir -p "$dir/$(dirname "$file")"
    curl --fail --silent --show-error --location --retry 3 \
        --proto '=https' --proto-redir '=https' \
        --output "$dir/$file" "$base/$file"
done
verify
echo "$commit" > "$dir/COMMIT"

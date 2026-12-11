#!/usr/bin/env bash
set -euo pipefail

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
module=$(go -C "$repo" list -m)

fail() {
    echo "install-check: FAIL: $*" >&2
    exit 1
}

work=$(mktemp -d)
trap 'chmod -R u+w "$work" 2>/dev/null || true; rm -rf "$work"' EXIT

git init -q --bare "$work/remote.git"
git -C "$repo" push -q "$work/remote.git" HEAD:refs/heads/install-check

export GIT_CONFIG_COUNT=1
export GIT_CONFIG_KEY_0="url.file://$work/remote.git.insteadOf"
export GIT_CONFIG_VALUE_0="https://$module"
export GOPRIVATE="$module"
export GOBIN="$work/bin"
unset GOFLAGS

echo "== go install $module/cmd/kshield@install-check =="
cd "$work"
go install "$module/cmd/kshield@install-check" || fail "go install failed"

"$GOBIN/kshield" version || fail "installed binary does not run"
echo "install-check: OK"

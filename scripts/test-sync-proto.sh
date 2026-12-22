#!/usr/bin/env bash
# Checks scripts/sync-proto.sh on a copy of its layout and a throwaway wafio-cp-backend checkout: --check passes after a
# sync and fails for an edited copy, for a tag go.mod does not name and for a copy that differs from its tag; without a
# checkout only proto/SOURCE is compared, and that is said.
set -euo pipefail
cd "$(dirname "$0")/.."

tree=$(mktemp -d)
trap 'rm -rf "$tree"' EXIT
agent=$tree/agent
cp_dir=$tree/cp
proto=$agent/proto/agent/v1/agent_control.proto
mkdir -p "$agent/scripts" "${proto%/*}" "$cp_dir/shared/proto/agent/v1"
cp scripts/sync-proto.sh "$agent/scripts/"
echo 'github.com/wafio/wafio-cp-backend/shared v9.9.9' >"$agent/go.mod"
echo 'syntax = "proto3";' >"$cp_dir/shared/proto/agent/v1/agent_control.proto"
git -C "$cp_dir" init -q
git -C "$cp_dir" add -A
git -C "$cp_dir" -c user.name=t -c user.email=t@example.com -c commit.gpgsign=false commit -q -m proto
git -C "$cp_dir" tag shared/v9.9.9

sync() { WAFIO_CP_BACKEND=$cp_dir "$agent/scripts/sync-proto.sh" "$@" 2>&1; }
fail() {
  echo "test-sync-proto: $1" >&2
  exit 1
}
passes() { sync --check >/dev/null || fail "$1: --check failed"; }
refuses() { # refuses <message part> <what happened>
  local out
  if out=$(sync --check); then fail "$2: --check passed"; fi
  case $out in *"$1"*) ;; *) fail "$2: no '$1' in: $out" ;; esac
}

sync shared/v9.9.9 >/dev/null
passes 'after a sync'

echo '// edited' >>"$proto"
refuses 'differs from the sha256 in proto/SOURCE' 'an edited copy'

# The same edit with its sha256 recorded: only the tag in the checkout still differs.
sed -i.bak "s/^sha256: .*/sha256: $(sha256sum "$proto" | cut -d' ' -f1)/" "$agent/proto/SOURCE"
refuses 'differs from shared/v9.9.9' 'a copy that is not the file at its tag'
sync shared/v9.9.9 >/dev/null

echo 'github.com/wafio/wafio-cp-backend/shared v9.9.10' >"$agent/go.mod"
refuses 'go.mod shared/v9.9.10' 'a tag go.mod does not name'
echo 'github.com/wafio/wafio-cp-backend/shared v9.9.9' >"$agent/go.mod"

rm -rf "$cp_dir/.git"
out=$(sync --check) || fail 'a missing checkout failed the check'
case $out in *'only proto/SOURCE was checked'*) ;; *) fail "a missing checkout was not said: $out" ;; esac
echo 'test-sync-proto: ok'

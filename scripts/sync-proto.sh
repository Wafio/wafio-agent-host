#!/usr/bin/env bash
# The agent protocol is owned by wafio-cp-backend (shared/proto) and copied here, so the Rust build needs no second checkout.
#
#   scripts/sync-proto.sh <tag>    copy the file as of <tag> from the wafio-cp-backend checkout and rewrite proto/SOURCE
#   scripts/sync-proto.sh --check  proto/SOURCE names the tag go.mod names and matches the file; with a checkout, the file matches the tag
#
# WAFIO_CP_BACKEND: path of the wafio-cp-backend checkout (default ../wafio-cp-backend).
set -euo pipefail
cd "$(dirname "$0")/.."

rel=shared/proto/agent/v1/agent_control.proto
dst=proto/agent/v1/agent_control.proto
cp_dir=${WAFIO_CP_BACKEND:-../wafio-cp-backend}

sha() { if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1; }
src_value() { sed -n "s/^$1: //p" proto/SOURCE; }
die() { echo "sync-proto: $*" >&2; exit 1; }

case "${1:-}" in
  --check)
    tag=$(src_value tag)
    [ "$(src_value sha256)" = "$(sha "$dst")" ] || die "$dst differs from the sha256 in proto/SOURCE"
    want=shared/$(awk '$1 == "github.com/wafio/wafio-cp-backend/shared" { print $2 }' go.mod)
    [ "$tag" = "$want" ] || die "proto/SOURCE names $tag, go.mod $want"
    if git -C "$cp_dir" rev-parse -q --verify "refs/tags/$tag" >/dev/null 2>&1; then
      git -C "$cp_dir" show "$tag:$rel" | cmp - "$dst" || die "$dst differs from $tag"
    else
      echo "sync-proto: tag $tag not found in $cp_dir, only proto/SOURCE was checked" >&2
    fi
    echo 'sync-proto: ok'
    ;;
  '' | -*)
    echo 'usage: scripts/sync-proto.sh <tag> | --check' >&2
    exit 2
    ;;
  *)
    git -C "$cp_dir" show "$1:$rel" >"$dst.new"
    mv "$dst.new" "$dst"
    printf '# Vendored copy; scripts/sync-proto.sh <tag> rewrites this file.\nrepo: Wafio/wafio-cp-backend\npath: %s\ntag: %s\nsha256: %s\n' "$rel" "$1" "$(sha "$dst")" >proto/SOURCE
    echo "sync-proto: $dst now as of $1"
    ;;
esac

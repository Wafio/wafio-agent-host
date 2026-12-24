#!/usr/bin/env bash
# Build what a release takes from this repository: the host agent, its eBPF objects and what ships with them.
#
#   scripts/build-dist.sh v2.0.0
#   scripts/build-dist.sh --rust v2.0.0    the agent of crates/ in place of the Go one
#
# Output, in dist/host-agent/:
#   wafio-host-agent                    the agent, linux/amd64, static
#   ebpf/wafio_{xdp,tc,trace,lsm}.o     the CO-RE objects
#   ebpf/COPYING, ebpf/src/             the GPL-2.0 text and the C source the objects were built from
#   systemd/wafio-host-agent.service    the unit
#   NOTICES.txt
#   VERSION                             the version
#   SHA256SUMS                          the SHA-256 of every file above
# scripts/release.sh of wafio-release takes the directory (--host-agent), adds the installer, packs the bundle and
# signs it. Nothing here is signed or uploaded. Bundle layout: deploy/BUNDLE.md of wafio-release.
#
# Needs: the Go toolchain named in go.mod, and Docker (BPF objects). With --rust, Docker instead of Go; the crates
# are kept in WAFIO_CACHE_DIR, default ~/.cache/wafio-dist.
set -euo pipefail

usage="usage: scripts/build-dist.sh [--rust] vX.Y.Z"
rust=
if [ "${1:-}" = --rust ]; then rust=1; shift; fi
version=${1:?$usage}
[ $# -eq 1 ] || { echo "$usage" >&2; exit 2; }
[[ $version =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9.]+)?$ ]] || { echo "version must look like v2.0.0" >&2; exit 2; }

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
out=$root/dist/host-agent

go_agent() {
  (cd "$root" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath \
    -ldflags="-s -w -X github.com/wafio/wafio-agent-host/internal/agent.AgentVersion=$version" \
    -o "$out/wafio-host-agent" ./cmd/wafio-host-agent)
}

# rust:1.99.1-alpine3.23 by digest: the channel of rust-toolchain.toml, with the musl C compiler that ring needs. A new
# channel is a new digest here.
musl_image=rust@sha256:51e1b72c7f236093c084f6e3051239f033fba9e4c0c1430cc2ed479d0a3bd14c

# A static musl binary. The source is mounted read-only, so the paths in the binary do not depend on the host.
rust_agent() {
  local channel cache=${WAFIO_CACHE_DIR:-$HOME/.cache/wafio-dist} target=${CARGO_TARGET_DIR:-$root/target}/musl
  channel=$(sed -n 's/^channel *= *"\(.*\)"/\1/p' "$root/rust-toolchain.toml")
  mkdir -p "$cache" "$target"
  # RUSTUP_TOOLCHAIN keeps rustup from installing the components that rust-toolchain.toml names.
  docker run --rm --platform linux/amd64 --user "$(id -u):$(id -g)" \
    -v "$root:/src:ro" -v "$cache:/cargo" -v "$target:/target" -w /src \
    -e CARGO_HOME=/cargo -e CARGO_TARGET_DIR=/target -e HOME=/tmp -e "RUSTUP_TOOLCHAIN=$channel" \
    -e "WAFIO_AGENT_VERSION=$version" -e CARGO_BUILD_JOBS \
    "$musl_image" nice -n 10 cargo build --release --locked -p wafio-host-agent
  install -m 0755 "$target/release/wafio-host-agent" "$out/wafio-host-agent"
  # Without it the agent reports "dev" to the control plane.
  grep -qaF -- "$version" "$out/wafio-host-agent" || {
    echo "build-dist.sh: the binary does not hold the version $version" >&2
    exit 1
  }
}

echo "[1/3] eBPF objects"
# A release always builds the default objects into build/ebpf at -mcpu=v1. BPF_OUT_DIR or BPF_EXTRA_CFLAGS left in the
# environment would otherwise write them elsewhere, or build objects that older kernels reject, while this script copies
# from the fixed build/ebpf.
# BPF_DOCKER=1: a release is built with the compiler and headers build-ebpf.sh pins, not the ones of this machine.
env -u BPF_OUT_DIR -u BPF_EXTRA_CFLAGS BPF_DOCKER=1 "$root/scripts/build-ebpf.sh"

echo "[2/3] wafio-host-agent $version (linux/amd64)"
rm -rf "$out"
mkdir -p "$out/ebpf/src" "$out/systemd"
if [ -n "$rust" ]; then rust_agent; else go_agent; fi

echo "[3/3] $out"
for o in wafio_xdp.o wafio_tc.o wafio_trace.o wafio_lsm.o; do
  install -m 0644 "$root/build/ebpf/$o" "$out/ebpf/$o"
done
# The objects are GPL-2.0: they ship with the source they were built from and the licence text.
install -m 0644 "$root/licenses/GPL-2.0.txt" "$out/ebpf/COPYING"
for f in "$root"/internal/ebpf/bpf/*.c "$root"/internal/ebpf/bpf/*.h; do
  install -m 0644 "$f" "$out/ebpf/src/"
done
install -m 0644 "$root/deploy/systemd/wafio-host-agent.service" "$out/systemd/"
install -m 0644 "$root/NOTICES.txt" "$out/NOTICES.txt"
printf '%s\n' "$version" > "$out/VERSION"
sha256() { if command -v sha256sum >/dev/null; then sha256sum "$@"; else shasum -a 256 "$@"; fi; }
(cd "$out" && find . -type f ! -name SHA256SUMS | sed 's|^\./||' | LC_ALL=C sort | while read -r f; do sha256 "$f"; done > SHA256SUMS)
sed 's/^/      /' "$out/SHA256SUMS"

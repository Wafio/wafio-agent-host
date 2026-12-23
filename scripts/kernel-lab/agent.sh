#!/usr/bin/env bash
# Runs the agent in a VM of each kernel of the lab, under systemd and its own unit: start without a control plane,
# restore of a saved firewall, packets against every firewall rule, trace events, alert, kill and denial, the local
# API, stop, crash and restart, and upgrade from the Go agent and back. While the Go agent is in the tree it runs
# the same scenarios, and the two must show the same. The scenarios are agent/*.py.
#
#   flock ~/wr/hr-heavy.lock scripts/kernel-lab/agent.sh debian12    one kernel
#   scripts/kernel-lab/agent.sh                                      all six, one after the other
#   AGENT_BIN=/path/to/wafio-host-agent scripts/kernel-lab/agent.sh  a binary built elsewhere
#   LAB_REUSE=1 scripts/kernel-lab/agent.sh debian11                 the binaries of the last run
#   LAB_PREPARE=1 scripts/kernel-lab/agent.sh                        build and fetch everything, boot nothing
#
# Needs Linux, Docker, /dev/kvm, Go (for the control plane of the lab and the Go agent) and what build-dist.sh
# --rust needs. Kernels and userlands are kept in LAB_CACHE (default ~/.cache/wafio-kernel-lab). Exit status: the
# number of kernels with a failed check. Console logs: build/agent-lab/<kernel>.log.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
lab=$root/scripts/kernel-lab
out=$root/build/agent-lab
cache=${LAB_CACHE:-$HOME/.cache/wafio-kernel-lab}
image=wafio-kernel-lab:1
kernels=("$@")
[ ${#kernels[@]} -gt 0 ] || kernels=(debian11 ubuntu2204 debian12 ubuntu2404 debian13 ubuntu2604)

. "$lab/fetch.sh"

# userland <name>: systemd, python and iproute2 of the release, built once.
userland() {
  [ -s "$cache/$1/userland.cpio.gz" ] && return 0
  echo "kernel-lab: building the $1 userland" >&2
  docker run --rm -v "$cache/$1":/out -v "$lab/agent/rootfs.sh":/rootfs.sh:ro -e NAME="$1" \
    -e OWNER="$(id -u):$(id -g)" "$(base_image "$1")" bash /rootfs.sh
}

cd "$root"
mkdir -p "$out/bin"
if [ -z "${LAB_REUSE:-}" ] || [ ! -x "$out/bin/rust" ]; then
  echo "kernel-lab: building the agents and the control plane of the lab" >&2
  scripts/build-ebpf.sh >/dev/null
  binary=${AGENT_BIN:-}
  if [ -z "$binary" ]; then
    scripts/build-dist.sh --rust v0.0.0-lab >/dev/null
    binary=dist/host-agent/wafio-host-agent
  fi
  install -m 755 "$binary" "$out/bin/rust"
  rm -f "$out/bin/go"
  if [ -d cmd/wafio-host-agent ]; then
    CGO_ENABLED=0 go build -trimpath \
      -ldflags "-s -w -X github.com/wafio/wafio-agent-host/internal/agent.AgentVersion=v0.0.0-go" \
      -o "$out/bin/go" ./cmd/wafio-host-agent
  fi
  CGO_ENABLED=0 go build -o "$out/bin/fakecp" ./tools/benchlab/fakecp
fi
docker build -q -t "$image" "$lab" >/dev/null

[ -c /dev/kvm ] || { echo "kernel-lab: the scenarios are timed and need /dev/kvm" >&2; exit 1; }
for k in "${kernels[@]}"; do
  fetch "$k"
  fetch_modules "$k"
  userland "$k"
done
# LAB_PREPARE=1 stops here, so that only the VMs have to run under a lock.
[ -z "${LAB_PREPARE:-}" ] || exit 0

work=
trap '[ -z "$work" ] || rm -rf "$work"' EXIT
failed=0
for k in "${kernels[@]}"; do
  work=$(mktemp -d "$out/initramfs.XXXXXX")
  mkdir -p "$work/lab/modules" "$work/lab/ebpf"
  cp -r "$out/bin" "$work/lab/bin"
  cp "$cache/$k/modules/"* "$work/lab/modules/"
  cp build/ebpf/*.o "$work/lab/ebpf/"
  cp "$lab/agent/"*.py "$lab/agent/init" "$lab/agent/wafio-lab.service" deploy/systemd/wafio-host-agent.service \
    "$work/lab/"
  # The userland first, then the lab: the kernel unpacks one archive after the other.
  docker run --rm -v "$work":/w -v "$cache/$k":/kernel:ro -e OWNER="$(id -u):$(id -g)" "$image" bash -c '
    set -euo pipefail
    cp /bin/busybox /w/lab/busybox
    chmod 755 /w/lab/init
    cd /w
    find lab | cpio -o -H newc -R 0:0 --quiet | gzip -1 | cat /kernel/userland.cpio.gz - > initramfs
    chown -R "$OWNER" /w'

  log=$out/$k.log
  docker run --rm --device /dev/kvm --cpus 2 --memory 3g --memory-swap 3g \
    -v "$cache/$k":/kernel:ro -v "$work":/w:ro "$image" \
    timeout 900 nice -n 10 qemu-system-x86_64 -machine accel=kvm -cpu host -smp 2 -m 2048 \
      -display none -monitor none -serial stdio -no-reboot -nic none \
      -kernel /kernel/vmlinuz -initrd /w/initramfs \
      -append "console=ttyS0 rdinit=/lab/init panic=1 loglevel=4 lsm=lockdown,yama,bpf systemd.unit=wafio-lab.service systemd.show_status=false" \
    2>&1 | tr -d '\r' > "$log" || true
  rm -rf "$work"
  work=

  echo "== $k: $(tr '\n' ' ' < "$cache/$k/package.txt")"
  grep -a '^LAB-BEGIN' "$log" || true
  grep -a '^LAB-CHECK' "$log" | grep -v '^LAB-CHECK PASS' || true
  awk '/^LAB-CHECK/ { n[$2]++ } END { printf "  "; for (v in n) printf " %s=%d", v, n[v]; print "" }' "$log"
  grep -a '^LAB-END' "$log" || true
  if ! grep -aq '^LAB-END bad=0 ' "$log"; then
    echo "   FAILED (see $log)"
    failed=$((failed + 1))
  fi
done
exit "$failed"

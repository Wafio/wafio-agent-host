#!/usr/bin/env bash
# Measure the host agent in a KVM guest: the agent as root in a cgroup with the
# limits of the demo host's drop-in, a fake control plane, a veth pair for packet load
# and a generator of traced syscalls. The agent binary is a parameter, so a build
# in any language runs the same load.
#
#   scripts/bench-lab/run.sh                      ubuntu2404, 1 vCPU, the Go agent
#   scripts/bench-lab/run.sh ubuntu2204
#   VCPUS=2 scripts/bench-lab/run.sh
#   AGENT_BIN=/path/wafio-host-agent scripts/bench-lab/run.sh
#   QUICK=1 PHASES=startup,idle scripts/bench-lab/run.sh
#
# Needs Linux, Docker, Go, clang and /dev/kvm. A run takes about five minutes. The guest
# runs under nice, so a busy host makes the numbers worse, not better; run it on a
# quiet machine and repeat it. Results: build/bench-lab/<kernel>-<profile>.json, the
# console log beside it, and a table on the terminal. Exit status 1: no result.
#
# AGENT_BIN    static agent binary (default: CGO_ENABLED=0 build of ./cmd/wafio-host-agent)
# VCPUS        1 (default) or 2
# CPU_QUOTA    the agent's CPUQuota in percent (default 40), MEM_HIGH_MB 600, MEM_MAX_MB 900
# CP_FILTER    forward filter of the fake control plane: builtin (default, what a new host gets) or empty
# QUICK, PHASES  short phases, and a comma list of the phases to run
# LAB_CMDLINE  more kernel command line, e.g. lsm=lockdown,yama,bpf
# BENCH_TMP    where the guest image is built (default build/bench-lab); /dev/shm saves the disk
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
lab=$root/scripts/kernel-lab
cache=${LAB_CACHE:-$HOME/.cache/wafio-kernel-lab}
kernel=${1:-ubuntu2404}
vcpus=${VCPUS:-1}
profile=${vcpus}cpu
out=$root/build/bench-lab
bin=$out/bin
image=wafio-kernel-lab:1
tools=(fakecp traceload pktload vmrun)
timeout_s=${LAB_TIMEOUT:-900}

[ "$vcpus" = 1 ] || [ "$vcpus" = 2 ] || { echo "VCPUS: 1 or 2" >&2; exit 2; }
. "$lab/fetch.sh"

build() {
  cd "$root"
  mkdir -p "$bin"
  echo "bench-lab: building the objects and the tools" >&2
  scripts/build-ebpf.sh >/dev/null
  for t in "${tools[@]}" report; do
    CGO_ENABLED=0 go build -trimpath -o "$bin/$t" "./tools/benchlab/$t"
  done
  if [ -n "${AGENT_BIN:-}" ]; then
    cp "$AGENT_BIN" "$bin/wafio-host-agent"
  else
    CGO_ENABLED=0 go build -trimpath -o "$bin/wafio-host-agent" ./cmd/wafio-host-agent
  fi
}

# initramfs <dir>: the guest root with the agent, the tools, the objects and the modules.
initramfs() {
  local work=$1 r=$1/root
  mkdir -p "$r/bench" "$r/modules"
  cp "$bin/wafio-host-agent" "${tools[@]/#/$bin/}" "$r/bench/"
  cp -r "$root/build/ebpf" "$r/bench/ebpf"
  cp "$cache/$kernel"/modules/* "$r/modules/"
  cp "$root/scripts/bench-lab/init" "$r/init"
  printf '%s' "-vcpus $vcpus -cpu-quota ${CPU_QUOTA:-40} -memory-high ${MEM_HIGH_MB:-600} -memory-max ${MEM_MAX_MB:-900}${CP_FILTER:+ -cp-filter $CP_FILTER}${QUICK:+ -quick}${PHASES:+ -phases $PHASES}" > "$r/bench/args"
  docker run --rm -v "$work":/w -e OWNER="$(id -u):$(id -g)" "$image" bash -c '
    set -e
    r=/w/root
    mkdir -p $r/bin $r/proc $r/sys $r/dev $r/tmp $r/etc
    cp /bin/busybox $r/bin/busybox
    for a in sh mount uname ls cat echo poweroff mkdir grep ip true false sleep insmod hostname; do ln -s busybox $r/bin/$a; done
    (cd $r && find . | cpio -o -H newc --quiet | gzip -1 > /w/initramfs.cpio.gz)
    rm -rf $r  # root-owned here; the host cannot remove it
    chown "$OWNER" /w/initramfs.cpio.gz'
}

boot() {
  local work=$1 log=$2 kvm=() accel=(-machine accel=tcg -cpu max)
  if [ -c /dev/kvm ]; then kvm=(--device /dev/kvm); accel=(-machine accel=kvm -cpu host); fi
  docker run --rm "${kvm[@]}" --cpus $((vcpus + 1)) --memory 3g --memory-swap 3g \
    -v "$cache/$kernel":/kernel:ro -v "$work":/w:ro "$image" \
    timeout "$timeout_s" nice -n 10 qemu-system-x86_64 "${accel[@]}" -smp "$vcpus" -m 2048 \
      -display none -monitor none -serial stdio -no-reboot \
      -kernel /kernel/vmlinuz -initrd /w/initramfs.cpio.gz \
      -append "console=ttyS0 rdinit=/init panic=1 loglevel=4 ${LAB_CMDLINE:-}" > "$log" 2>&1 || true
}

build
fetch "$kernel"
fetch_modules "$kernel"
docker build -q -t "$image" "$lab" >/dev/null
work=$(mktemp -d "${BENCH_TMP:-$out}/initramfs.XXXXXX")
trap 'rm -rf "$work" || true' EXIT
initramfs "$work"
log=$out/$kernel-$profile.log
echo "bench-lab: booting $kernel on $vcpus vCPU ($(tr '\n' ' ' < "$cache/$kernel/package.txt"))" >&2
boot "$work" "$log"
"$bin/report" parse -log "$log" -out "$out/$kernel-$profile.json" || { echo "bench-lab: no result, see $log" >&2; exit 1; }
"$bin/report" table "$out/$kernel-$profile.json"

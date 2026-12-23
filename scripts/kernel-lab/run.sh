#!/usr/bin/env bash
# Boot distribution kernels with BPF-LSM on (lsm=lockdown,yama,bpf) in QEMU and
# run the kernel tests of internal/ebpf inside: the verifier, the LSM object and
# the denial tests, which skip on a kernel without bpf in its LSM list (every
# little-vm-helper image of ebpf-vm.yml), and the open path test of the trace
# object. Then the lab test of crates/bpf, a static musl binary, attaches all four
# objects through the crate, reads ring and perf events and detaches. The loader's
# kernel tests of the crate, which need root, run from its unit test binary.
#
#   scripts/kernel-lab/run.sh                      debian11 ubuntu2204 debian12 ubuntu2404 debian13 ubuntu2604
#   scripts/kernel-lab/run.sh debian11 debian13    some of them
#   LAB_TESTS='^TestKernelLSMDenies$' scripts/kernel-lab/run.sh
#   LAB_TESTS='^$' scripts/kernel-lab/run.sh       the Rust tests only
#
# Needs Linux, Docker, Go, Rust with the x86_64-unknown-linux-musl target and
# /dev/kvm (without it QEMU runs in TCG, many times slower). The kernels come from the distribution archives once and are kept in
# LAB_CACHE (default ~/.cache/wafio-kernel-lab). Each VM gets 2 CPUs and 1.5 GB
# under nice. Exit status: the number of kernels with a failed test or no end
# marker. Console logs: build/kernel-lab/<kernel>.log.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
lab=$root/scripts/kernel-lab
out=$root/build/kernel-lab
cache=${LAB_CACHE:-$HOME/.cache/wafio-kernel-lab}
tests=${LAB_TESTS:-'^(TestBPFObjectsPassVerifier|TestBPFTraceVerifierBudget|TestBPFLSMObjectLoads|TestKernelLSMDenies|TestKernelLSMArms|TestKernelLSMDeniesBeforeKill|TestKernelOpenPathOnUntouchedPage)$'}
image=wafio-kernel-lab:1
kernels=("$@")
[ ${#kernels[@]} -gt 0 ] || kernels=(debian11 ubuntu2204 debian12 ubuntu2404 debian13 ubuntu2604)

. "$lab/fetch.sh"

cd "$root"
echo "kernel-lab: building the objects and the test binary" >&2
scripts/build-ebpf.sh >/dev/null
CGO_ENABLED=0 go test -c -o build/ebpf-kernel.test ./internal/ebpf/
built=$(cargo test --locked -p wafio-host-bpf --lib --test lab --target x86_64-unknown-linux-musl --no-run \
  --message-format=json-render-diagnostics)
binary() { sed -n 's/.*"executable":"\([^"]*\/'"$1"'-[^"]*\)".*/\1/p' <<<"$built"; }
rust_test=$(binary lab)
rust_unit=$(binary wafio_host_bpf)
[ -x "$rust_test" ] && [ -x "$rust_unit" ] || { echo "kernel-lab: cargo built no test binaries" >&2; exit 1; }
for k in "${kernels[@]}"; do
  fetch "$k"
  fetch_modules "$k"
done
docker build -q -t "$image" "$lab" >/dev/null

mkdir -p "$out"
work=$(mktemp -d "$out/initramfs.XXXXXX")
trap 'rm -rf "$work" || true' EXIT
mkdir -p "$work/root/objs"
cp -r build/ebpf "$work/root/objs/ebpf"
cp build/ebpf-kernel.test "$work/root/objs/"
cp "$rust_test" "$work/root/objs/rust-lab.test"
cp "$rust_unit" "$work/root/objs/rust-unit.test"
for k in "${kernels[@]}"; do
  mkdir -p "$work/root/modules/$k"
  cp "$cache/$k/modules/"* "$work/root/modules/$k/"
done
cp "$lab/init" "$work/root/init"
printf '%s' "$tests" > "$work/root/lab-tests"
docker run --rm -v "$work":/w -e OWNER="$(id -u):$(id -g)" "$image" bash -c '
  set -e
  r=/w/root
  mkdir -p $r/bin $r/proc $r/sys $r/dev $r/tmp
  cp /bin/busybox $r/bin/busybox
  for a in sh mount uname ls cat echo poweroff mkdir grep ip true insmod; do ln -s busybox $r/bin/$a; done
  (cd $r && find . | cpio -o -H newc --quiet | gzip -1 > /w/initramfs.cpio.gz)
  rm -rf $r  # root-owned here; the host cannot remove it
  chown "$OWNER" /w/initramfs.cpio.gz'

kvm=(); accel=(-machine accel=tcg -cpu max)
if [ -c /dev/kvm ]; then kvm=(--device /dev/kvm); accel=(-machine accel=kvm -cpu host); fi
failed=0
for k in "${kernels[@]}"; do
  log=$out/$k.log
  docker run --rm "${kvm[@]}" --cpus 2 --memory 2g --memory-swap 2g \
    -v "$cache/$k":/kernel:ro -v "$work":/w:ro "$image" \
    timeout 1200 nice -n 10 qemu-system-x86_64 "${accel[@]}" -smp 2 -m 1536 \
      -display none -monitor none -serial stdio -no-reboot \
      -kernel /kernel/vmlinuz -initrd /w/initramfs.cpio.gz \
      -append "console=ttyS0 rdinit=/init panic=1 loglevel=4 lsm=lockdown,yama,bpf wafio_lab_kernel=$k" > "$log" 2>&1 || true
  echo "== $k: $(tr '\n' ' ' < "$cache/$k/package.txt")"
  grep -aE '^(LAB-|--- |test )' "$log" || true
  if ! grep -q '^LAB-END' "$log" || [ "$(grep -c '^LAB-RUST-EXIT 0' "$log")" != 2 ] || grep -q '^--- FAIL' "$log"; then
    echo "   FAILED (see $log)"
    failed=$((failed + 1))
  fi
done
exit "$failed"

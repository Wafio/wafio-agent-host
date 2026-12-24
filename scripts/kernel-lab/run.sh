#!/usr/bin/env bash
# Boot distribution kernels with BPF-LSM on (lsm=lockdown,yama,bpf) in QEMU and
# run the kernel tests of internal/ebpf inside: the verifier, the LSM object and
# the denial tests, which skip on a kernel without bpf in its LSM list (every
# little-vm-helper image of ebpf-vm.yml), the open path test of the trace object,
# the takeover of forwarded connections and the reads of a process that execs.
# Then the firewall scenarios of internal/ebpf/integration that need real
# connections on a veth pair, and last the Rust tests: the lab test of crates/bpf, a
# static musl binary, attaches all four objects through the crate, reads ring and
# perf events and detaches; the loader's kernel tests run from the unit test binary
# of the crate, and those of crates/firewall from its own.
#
#   scripts/kernel-lab/run.sh                      debian11 ubuntu2204 debian12 ubuntu2404 debian13 ubuntu2604
#   scripts/kernel-lab/run.sh debian11 debian13    some of them
#   LAB_TESTS='^TestKernelLSMDenies$' LAB_SCENARIOS='^$' scripts/kernel-lab/run.sh
#   LAB_LSM=lockdown,yama LAB_TESTS=none LAB_SCENARIOS=AgentLSMDeny scripts/kernel-lab/run.sh debian13
#   LAB_TESTS=none LAB_SCENARIOS=none scripts/kernel-lab/run.sh   the Rust tests only
#
# Needs Linux, Docker, Go, Rust with the x86_64-unknown-linux-musl target and
# /dev/kvm (without it QEMU runs in TCG, many times slower). The kernels come from
# the distribution archives once and are kept in LAB_CACHE (default
# ~/.cache/wafio-kernel-lab). Each VM gets 2 CPUs and 1.5 GB
# under nice. Exit status: the number of kernels with a failed test, a test
# without a result, no test at all or no end marker. Console logs:
# build/kernel-lab/<kernel>.log.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
lab=$root/scripts/kernel-lab
out=$root/build/kernel-lab
cache=${LAB_CACHE:-$HOME/.cache/wafio-kernel-lab}
tests=${LAB_TESTS:-'^(TestBPFObjectsPassVerifier|TestBPFTraceVerifierBudget|TestBPFLSMObjectLoads|TestKernelLSMDenies|TestKernelLSMScratchClaims|TestKernelLSMArms|TestKernelLSMDeniesBeforeKill|TestKernelKillBlocking[A-Za-z]+|TestKernelOpenPathOnUntouchedPage|TestKernelTraceCalls|TestKernelAnsweredCalls|TestKernelConnect(Race|Rewritten)|TestKernelRefused[A-Za-z]+|TestKernelOpenAfterARefusedCreate|TestKernelTraceTerminalOwner|TestKernelTraceForeignCalls|TestKernelTraceUserNamespace(|Package|SetID)|TestKernelAcceptProbeFollowsThePolicies|TestKernelDemandProbesFollowThePolicies|TestKernelTraceExecOnUntouchedPages|TestKernelTraceExecDirectory|TestKernelAttachFunction|TestKernelRawSendInstead|TestKernelUnitCapabilities|TestKernelRulesKeepTheirScope|TestKernelFlowPolicyMatchesPrograms|TestKernelTakeOver(Forwarded|KeepsAge|WhileRunning|FollowsPush)|TestKernelImages[A-Za-z]+|TestKernelEarlierConnections|TestKernelAttachToAReplacedInterface|TestExecLoopWithALoaderVariableIsNeverProtected|TestProcessReadJustAfterItsStartIsProtected|TestKernelInbound(UDPKeepsHostFlows|UDPUnderSynPressure|TableOnlyWhenShared)|TestKernelAcceptedAfterHandshake|TestKernelAgentUIDsStay|TestKernelControlPlaneForAgents|TestKernelOpenedFile(|Kills|Names|FromAnyDirectory)|TestKernelProbesUnderLoad)$'}
scenarios=${LAB_SCENARIOS:-'^TestVMScenario(LostConnectionIsReset|TimeWaitPortsReused|IPv6Neighbours|ResetsReachClients|HalfClosedClientGetsAnswer|ContainerFlowsSurvive(Restart|Kill)|RestartKeepsThePolicy|TakeOverSparesOpenSessions|RestartWithoutControlPlane|RestartUnderStreams|NativeXDPRefused|StartFailsAndPasses|LostHooks|AgentKeepsTheFirewall|AgentKills|AgentLSMDeny|AcceptedConnections|ControlPlaneFor(Agents|Containers))$'}
image=wafio-kernel-lab:5
kernels=("$@")
[ ${#kernels[@]} -gt 0 ] || kernels=(debian11 ubuntu2204 debian12 ubuntu2404 debian13 ubuntu2604)

. "$lab/fetch.sh"

cd "$root"
echo "kernel-lab: building the objects and the test binaries" >&2
scripts/build-ebpf.sh >/dev/null
CGO_ENABLED=0 go test -c -o build/ebpf-kernel.test ./internal/ebpf/
CGO_ENABLED=0 go test -c -o build/ebpf-vm-scenarios.test ./internal/ebpf/integration/
CGO_ENABLED=0 go build -o build/wafio-host-agent ./cmd/wafio-host-agent
built=$(cargo test --locked -p wafio-host-bpf --lib --test lab --target x86_64-unknown-linux-musl --no-run \
  --message-format=json-render-diagnostics)
# The firewall crate builds C code, which needs a musl compiler for that target: its test binary links glibc statically.
built+=$'\n'$(RUSTFLAGS='-C target-feature=+crt-static' cargo test --locked -p wafio-host-firewall --lib \
  --target x86_64-unknown-linux-gnu --no-run --message-format=json-render-diagnostics)
binary() { sed -n 's/.*"executable":"\([^"]*\/'"$1"'-[^"]*\)".*/\1/p' <<<"$built"; }
rust_test=$(binary lab)
rust_unit=$(binary wafio_host_bpf)
rust_firewall=$(binary wafio_host_firewall)
[ -x "$rust_test" ] && [ -x "$rust_unit" ] && [ -x "$rust_firewall" ] || { echo "kernel-lab: cargo built no test binaries" >&2; exit 1; }
for k in "${kernels[@]}"; do fetch "$k"; done
docker build -q -t "$image" "$lab" >/dev/null

mkdir -p "$out"
work=$(mktemp -d "$out/initramfs.XXXXXX")
trap 'rm -rf "$work" || true' EXIT
mkdir -p "$work/root/objs"
cp -r build/ebpf "$work/root/objs/ebpf"
cp build/ebpf-kernel.test build/ebpf-vm-scenarios.test build/wafio-host-agent "$work/root/objs/"
cp "$rust_test" "$work/root/objs/rust-lab.test"
cp "$rust_unit" "$work/root/objs/rust-unit.test"
cp "$rust_firewall" "$work/root/objs/rust-firewall.test"
for k in "${kernels[@]}"; do
  mkdir -p "$work/root/modules/$k"
  cp "$cache/$k"/modules/* "$work/root/modules/$k/"
done
cp "$lab/init" "$work/root/init"
printf '%s' "$tests" > "$work/root/lab-tests"
printf '%s' "$scenarios" > "$work/root/lab-scenarios"
docker run --rm -v "$work":/w -e OWNER="$(id -u):$(id -g)" "$image" bash -c '
  set -e
  r=/w/root
  mkdir -p $r/bin $r/proc $r/sys $r/dev $r/tmp
  cp /bin/busybox $r/bin/busybox
  for a in sh mount uname ls cat echo poweroff mkdir grep ip insmod true tee awk chmod gzip; do ln -s busybox $r/bin/$a; done
  # The user namespace test unpacks a package with GNU tar and coreutils.
  cp /usr/sbin/nft /usr/sbin/dmsetup /bin/sleep /bin/tar /bin/chown /usr/sbin/chroot $r/bin/
  cp /package.tar.gz $r/
  cp -L --parents $(ldd /usr/sbin/nft /usr/sbin/dmsetup /bin/sleep /bin/bash /bin/tar /bin/chown /usr/sbin/chroot | grep -o "/[^ ]*\.so[^ :]*" | sort -u) $r/
  # Copies of bash that stand in for protected programs, on a disk the tests slow down.
  mkdir -p /tmp/slow/usr/sbin /tmp/slow/usr/bin /tmp/slow/usr/local/bin
  cp /bin/bash /tmp/slow/usr/sbin/sshd; cp /bin/bash /tmp/slow/usr/bin/dockerd; cp /bin/bash /tmp/slow/usr/local/bin/wafio-waf-agent
  truncate -s 16M $r/slow.ext4; mke2fs -q -t ext4 -O ^has_journal -d /tmp/slow $r/slow.ext4
  # usr-bin/true is mounted over /usr/bin: a program there on a file system with generations.
  mkdir -p $r/images /tmp/seed/usr-bin; cp /bin/busybox /tmp/seed/usr-bin/true
  truncate -s 16M $r/images.ext4; mke2fs -q -t ext4 -O ^has_journal -d /tmp/seed $r/images.ext4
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
    timeout 1800 nice -n 10 qemu-system-x86_64 "${accel[@]}" -smp 2 -m 1536 \
      -display none -monitor none -serial stdio -no-reboot \
      -kernel /kernel/vmlinuz -initrd /w/initramfs.cpio.gz \
      -append "console=ttyS0 rdinit=/init panic=1 loglevel=4 lsm=${LAB_LSM:-lockdown,yama,bpf} lab=$k" > "$log" 2>&1 || true
  echo "== $k: $(tr '\n' ' ' < "$cache/$k/package.txt")"
  grep -aE '^(LAB-|--- |test )' "$log" || true
  if ! grep -q '^LAB-END' "$log" || [ "$(grep -c '^LAB-RUST-EXIT 0' "$log")" != 3 ] ||
    { [ "$tests$scenarios" != nonenone ] && ! grep -q '^LAB-RESULTS [1-9]' "$log"; } || grep -qE '^(--- FAIL|LAB-NO-RESULT| *--- SKIP: TestVMScenario)' "$log"; then
    echo "   FAILED (see $log)"
    failed=$((failed + 1))
  fi
done
exit "$failed"

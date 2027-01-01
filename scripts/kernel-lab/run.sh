#!/usr/bin/env bash
# Boot distribution kernels with BPF-LSM on (lsm=lockdown,yama,bpf) in QEMU and
# run the kernel tests of internal/ebpf inside: the verifier, the LSM object and
# the denial tests, which skip on a kernel without bpf in its LSM list (every
# little-vm-helper image of ebpf-vm.yml), the open path test of the trace object,
# the takeover of forwarded connections and the reads of a process that execs.
# Then the firewall scenarios of internal/ebpf/integration that need real
# connections on a veth pair.
#
#   scripts/kernel-lab/run.sh                      debian11 ubuntu2204 debian12 ubuntu2404 debian13 ubuntu2604
#   scripts/kernel-lab/run.sh debian11 debian13    some of them
#   LAB_TESTS='^TestKernelLSMDenies$' LAB_SCENARIOS='^$' scripts/kernel-lab/run.sh
#   LAB_LSM=lockdown,yama LAB_TESTS=none LAB_SCENARIOS=AgentLSMDeny scripts/kernel-lab/run.sh debian13
#
# Needs Linux, Docker, Go and /dev/kvm (without it QEMU runs in TCG, many times
# slower). The kernels come from the distribution archives once and are kept in
# LAB_CACHE (default ~/.cache/wafio-kernel-lab). Each VM gets 2 CPUs and 1.5 GB
# under nice. Exit status: the number of kernels with a failed test, a test
# without a result, no test at all or no end marker. Console logs:
# build/kernel-lab/<kernel>.log.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
lab=$root/scripts/kernel-lab
out=$root/build/kernel-lab
cache=${LAB_CACHE:-$HOME/.cache/wafio-kernel-lab}
tests=${LAB_TESTS:-'^(TestBPFObjectsPassVerifier|TestBPF(Trace|Firewall)VerifierBudget|TestKernelMapFull[A-Za-z]*|TestKernelPortRuleLog(|UnderLoad)|TestKernelRateLimitReason|TestBPFLSMObjectLoads|TestKernelLSMDenies|TestKernelLSMScratchClaims|TestKernelLSMArms|TestKernelLSMDeniesBeforeKill|TestKernelLSMJudgesByOneVersion|TestKernelLSMChangesUnderLoad|TestKernelKillBlocking[A-Za-z]+|TestKernelKillCandidateNeedsAMatch|TestKernelOpenResult(FromTheStart|OffEndsTheHold)|TestKernelOpenPathOnUntouchedPage|TestKernelTraceCalls|TestKernelAnsweredCalls|TestKernelConnect(Race|Rewritten)|TestKernelRefused[A-Za-z]+|TestKernelOpenAfterARefusedCreate|TestKernelTraceTerminalOwner|TestKernelTraceForeignCalls|TestKernelTrace32Bit[A-Za-z]+|TestKernelTraceUringSockets|TestKernelTraceUserNamespace(|Package|SetID)|TestKernelAcceptProbeFollowsThePolicies|TestKernelDemandProbes[A-Za-z]+|TestKernelTraceExecOnUntouchedPages|TestKernelTraceExecDirectory|TestKernelAttachFunction|TestKernelRawSendInstead|TestKernelUnitCapabilities|TestKernelServiceFacts|TestKernelRulesKeepTheirScope|TestKernelFlowPolicyMatchesPrograms|TestKernelJail[A-Za-z]+|TestKernelTraceTimeAfterAClockStep|TestKernelHostFlowWithFixedPortsAfterPolicy|TestKernelTakeOver(Forwarded|KeepsAge|WhileRunning|FollowsPush|KeepsOutWhatComesBack)|TestKernelImages[A-Za-z]+|TestKernelEarlierConnections|TestKernelAttachToAReplacedInterface|TestExecLoopWithALoaderVariableIsNeverProtected|TestProcessReadJustAfterItsStartIsProtected|TestKernelInbound(UDPKeepsHostFlows|UDPUnderSynPressure|TableOnlyWhenShared)|TestKernelAcceptedAfterHandshake|TestKernelAgentUIDsStay|TestKernelControlPlaneForAgents|TestKernelOpenedFile(|Kills|Names|FromAnyDirectory)|TestKernelProbesUnderLoad|TestKernelProgram(Path|OfAScript|OfTwoThreads)|TestKernelProtected[A-Za-z]+|TestKernelOwnProcMount|TestKernelProcessFilesHeld|TestKernelKillWithoutOwnProc|TestKernelRequestOfAWaitingKill)$'}
scenarios=${LAB_SCENARIOS:-'^TestVMScenario(LostConnectionIsReset|TimeWaitPortsReused|IPv6Neighbours|ResetsReachClients|HalfClosedClientGetsAnswer|ContainerFlowsSurvive(Restart|Kill)|RestartKeepsThePolicy|TakeOverSparesOpenSessions|RestartWithoutControlPlane|RestartUnderStreams|NativeXDPRefused|StartFailsAndPasses|LostHooks|AgentKeepsTheFirewall|AgentKills|AgentSSH|AgentLSMDeny|AcceptedConnections|JailPushSparesAnswers|ControlPlaneFor(Agents|Containers))$'}
image=wafio-kernel-lab:6
mods='veth sch_ingress cls_bpf nft_chain_nat nft_masq nft_nat nf_conntrack_netlink bridge bonding macvlan dummy can_raw loop ext4 overlay dm_delay'
kernels=("$@")
[ ${#kernels[@]} -gt 0 ] || kernels=(debian11 ubuntu2204 debian12 ubuntu2404 debian13 ubuntu2604)

# fetch <name>: the newest generic kernel image of a release, from its own
# archive, with the modules the scenarios need (veth, TC before 6.6, address
# translation, bridge, bond, macvlan), can_raw for a second raw_sendmsg beside the kernel's,
# loop and ext4 for a file system with inode generations, overlay, dm_delay for a slow
# disk, and order.txt, which names them dependencies first.
fetch() {
  local name=$1 base
  case $name in
    debian11) base=debian:11 ;;
    ubuntu2204) base=ubuntu:22.04 ;;
    debian12) base=debian:12-slim ;;
    ubuntu2404) base=ubuntu:24.04 ;;
    debian13) base=debian:13-slim ;;
    ubuntu2604) base=ubuntu:26.04 ;;
    *) echo "unknown kernel $name (debian11 ubuntu2204 debian12 ubuntu2404 debian13 ubuntu2604)" >&2; return 2 ;;
  esac
  [ -s "$cache/$name/vmlinuz" ] && [ "$(cat "$cache/$name/modules.txt" 2>/dev/null)" = "$mods" ] && return 0
  mkdir -p "$cache/$name"
  echo "kernel-lab: fetching the $name kernel" >&2
  docker run --rm -v "$cache/$name":/out -e NAME="$name" -e MODS="$mods" -e OWNER="$(id -u):$(id -g)" "$base" bash -c '
    set -euo pipefail
    export DEBIAN_FRONTEND=noninteractive
    # Debian 11 left the main mirrors at the end of its LTS.
    if [ "$NAME" = debian11 ]; then
      printf "deb http://archive.debian.org/debian bullseye main\ndeb http://archive.debian.org/debian-security bullseye-security main\n" > /etc/apt/sources.list
      rm -f /etc/apt/sources.list.d/*
      apt-get -o Acquire::Check-Valid-Until=false update -q >/dev/null
    else
      apt-get update -q >/dev/null
    fi
    case $NAME in ubuntu*) meta=linux-image-generic ;; *) meta=linux-image-amd64 ;; esac
    pkg=$(apt-cache depends "$meta" | awk "/Depends: linux-image-[0-9]/{print \$2; exit}")
    [ -n "$pkg" ] || { echo "no kernel package behind $meta" >&2; exit 1; }
    mkdir -p /tmp/dl && cd /tmp/dl && apt-get download "$pkg" >/dev/null 2>&1
    dpkg-deb -f ./*.deb Package Version > /out/package.txt
    # Ubuntu keeps the modules in a package of their own.
    case $NAME in ubuntu*) apt-get download "${pkg/image/modules}" >/dev/null 2>&1 ;; esac
    for deb in ./*.deb; do dpkg-deb -x "$deb" /tmp/x; done
    cp /tmp/x/boot/vmlinuz-* /out/vmlinuz
    apt-get install -y -q --no-install-recommends kmod xz-utils zstd >/dev/null 2>&1
    [ -d /tmp/x/lib ] || ln -s usr/lib /tmp/x/lib
    release=$(ls /tmp/x/lib/modules)
    depmod -b /tmp/x "$release"
    mkdir -p /out/modules
    for m in $MODS; do
      modprobe -d /tmp/x -S "$release" --show-depends "$m"
    done > /tmp/depends
    awk "\$1 == \"insmod\" && !seen[\$2]++ {print \$2}" /tmp/depends | while read -r f; do
      m=$(basename "$f" | sed "s/\.ko.*//").ko
      case $f in
        *.ko) cp "$f" "/out/modules/$m" ;;
        *.xz) xz -dc "$f" > "/out/modules/$m" ;;
        *.zst) zstd -dcq "$f" > "/out/modules/$m" ;;
      esac
      echo "$m"
    done > /tmp/order
    cp /tmp/order /out/modules/order.txt
    printf %s "$MODS" > /out/modules.txt
    chown -R "$OWNER" /out' || { rm -rf "${cache:?}/$name"; return 1; }
}

cd "$root"
echo "kernel-lab: building the objects and the test binaries" >&2
scripts/build-ebpf.sh >/dev/null
CGO_ENABLED=0 go test -c -o build/ebpf-kernel.test ./internal/ebpf/
CGO_ENABLED=0 go test -c -o build/ebpf-vm-scenarios.test ./internal/ebpf/integration/
CGO_ENABLED=0 go build -o build/wafio-host-agent ./cmd/wafio-host-agent
for k in "${kernels[@]}"; do fetch "$k"; done
docker build -q -t "$image" "$lab" >/dev/null

mkdir -p "$out"
work=$(mktemp -d "$out/initramfs.XXXXXX")
trap 'rm -rf "$work" || true' EXIT
mkdir -p "$work/root/objs"
cp -r build/ebpf "$work/root/objs/ebpf"
cp build/ebpf-kernel.test build/ebpf-vm-scenarios.test build/wafio-host-agent "$work/root/objs/"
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
  # The user namespace test unpacks a package with GNU tar and coreutils; env starts a script.
  cp /usr/bin/env /usr/sbin/nft /usr/sbin/dmsetup /bin/sleep /bin/tar /bin/chown /usr/sbin/chroot $r/bin/
  cp /package.tar.gz $r/
  cp -L --parents $(ldd /usr/sbin/nft /usr/sbin/dmsetup /bin/sleep /bin/bash /bin/tar /bin/chown /usr/sbin/chroot | grep -o "/[^ ]*\.so[^ :]*" | sort -u) $r/
  # Copies of bash that stand in for protected programs, on a disk the tests slow down.
  mkdir -p /tmp/slow/usr/sbin /tmp/slow/usr/bin /tmp/slow/usr/local/bin /tmp/slow/usr/local/qcloud/YunJing/YDEyes
  cp /bin/bash /tmp/slow/usr/sbin/sshd; cp /bin/bash /tmp/slow/usr/bin/dockerd; cp /bin/bash /tmp/slow/usr/local/bin/wafio-waf-agent
  cp /bin/bash /tmp/slow/usr/local/qcloud/YunJing/YDEyes/YDService
  truncate -s 16M $r/slow.ext4; mke2fs -q -t ext4 -O ^has_journal -d /tmp/slow $r/slow.ext4
  # usr-bin/true is mounted over /usr/bin: a program there on a file system with generations.
  mkdir -p $r/images /tmp/seed/usr-bin; cp /bin/busybox /tmp/seed/usr-bin/true
  truncate -s 64M $r/images.ext4; mke2fs -q -t ext4 -O ^has_journal -d /tmp/seed $r/images.ext4
  # The SSH scenario; its newer C library also runs the programs above.
  cp -a /ssh/. $r/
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
    timeout 2400 nice -n 10 qemu-system-x86_64 "${accel[@]}" -smp 2 -m 1536 \
      -display none -monitor none -serial stdio -no-reboot \
      -kernel /kernel/vmlinuz -initrd /w/initramfs.cpio.gz \
      -append "console=ttyS0 rdinit=/init panic=1 loglevel=4 lsm=${LAB_LSM:-lockdown,yama,bpf} lab=$k" > "$log" 2>&1 || true
  echo "== $k: $(tr '\n' ' ' < "$cache/$k/package.txt")"
  grep -E '^(LAB-BEGIN|LAB-NO-RESULT|--- )' "$log" || true
  if ! grep -q '^LAB-END' "$log" || ! grep -q '^LAB-RESULTS [1-9]' "$log" || grep -qE '^(--- FAIL|LAB-NO-RESULT| *--- SKIP: TestVMScenario)' "$log"; then
    echo "   FAILED (see $log)"
    failed=$((failed + 1))
  fi
done
# A skip is no failure: name what did not run.
for k in "${kernels[@]}"; do sed -n "s/^ *--- SKIP: \([^ ]*\).*/kernel-lab: $k skipped \1/p" "$out/$k.log"; done
exit "$failed"

# Linux lab for the host agent

The unit tests cover the Go logic. The BPF programs, the kernel verifier, packet
handling, the firewall lockout guards and process kill need a real Linux kernel,
so they are tested in a lab. This page says what the lab needs and which test
runs where.

## What the lab needs

- Linux x86_64, kernel 5.10 or later with BTF (`ls /sys/kernel/btf/vmlinux`).
- Root, for loading BPF programs and attaching XDP and TC hooks.
- `clang`, `llvm` and `libbpf-dev` to build the objects natively, or Docker
  (`scripts/build-ebpf.sh` falls back to a pinned `ubuntu:24.04` container).
- A disposable machine or VM for the firewall scenarios: they change the
  firewall of the machine they run on.

Build the objects from the BPF sources of the same commit as the Go code: the
map layouts change between versions, so tests use fresh private maps, and
reusing old pinned maps is not supported.

## Test ladder

| Level | Command | Needs |
|---|---|---|
| Go tests | `go test ./...` | Linux, nothing privileged; kernel tests skip |
| Stack headroom | part of `go test ./internal/ebpf/` | clang, llvm-objdump, libbpf headers (`WAFIO_BPF_INCLUDE` names an extra include directory) |
| Verifier and budgets | `WAFIO_TEST_BPF_DIR=build/ebpf go test -count=1 -run 'TestBPFObjectsPassVerifier\|TestBPFFirewallVerifierBudget\|TestBPFTraceVerifierBudget' ./internal/ebpf/` | root, objects from `scripts/build-ebpf.sh` |
| Integration fixtures | see `internal/ebpf/integration/README.md` | root, `WAFIO_EBPF_INTEGRATION=1`, an authorized lab |
| Lockout and Kill scenarios | `.github/workflows/ebpf-vm.yml` (dispatch) | a VM per kernel: 5.10, 5.15, 6.1 and 6.12 |
| Full maps | `WAFIO_TEST_BPF_DIR=build/ebpf go test -count=1 -run 'TestBPFObjectMapSizes\|TestTraceProtectedImagesMapMatchesAgent\|TestKernelMapFull' ./internal/ebpf/` | root, objects |
| BPF-LSM denial in distribution kernels | `scripts/kernel-lab/run.sh [debian11 ubuntu2204 debian12 ubuntu2404 debian13 ubuntu2604]`, also the `kernel-lab` job of `ebpf-vm.yml` | Linux, Docker, Go and `/dev/kvm`; boots each kernel in QEMU with `lsm=lockdown,yama,bpf` and runs the verifier, the LSM object, the denial tests, which skip on a kernel without `bpf` in its LSM list (every little-vm-helper image), `TestKernelOpenPathOnUntouchedPage` (an open of a path on a file page the process never touched must reach the ring with its path), `TestKernelTrace*` (the event of every recorded call, 32-bit and x32 calls, sockets through io_uring, the calls of root in a user namespace, a package unpacked there, an exec from untouched pages), `TestKernelAnsweredCalls` (io_uring in a thread whose seccomp filter answers a call keeps its own events), `TestKernelKillBlocking*` (Kill blocking turned on and off while the agent runs, a failed attach or table write, an agent that ends while it is on, and a stop, from the start of which nothing is refused), `TestKernelKillCandidateNeedsAMatch` (with a Kill policy for one process name, a refused open by another is stored with its outcome and the named process is still killed), `TestKernelOpenResult*` (an open made while the probes attach is stored with its outcome, and the hold ends where results are off), `TestKernelConnect*` (the event has the address that the kernel took when another thread changes it, and there is one event when a cgroup program sends the connection elsewhere), `TestKernelRefused*` (a connect, a send, an open, an unlink, a rename and a link, as system calls, through io_uring and of 32-bit code, leave one event and one kill when nothing refuses them, when Kill blocking does and when another security module does, a refused new file that a Kill policy names goes to the ring of the kill candidates, an open leaves its event whatever the thread was refused before, an unlink and a rename that Kill blocking refuses for a policy with standard coverage leave one and no kill, and the probe for refused sends comes and goes with Kill blocking), `TestKernelDemandProbes*` (the probes that wait for a policy, each time one needs them, while a program holds up the grace periods of the kernel and the other policies kill, and when the kernel attaches one after the stop), `TestKernelOpenedFile*` (a policy with full coverage on a directory and the opens that reach a file in it by a link, io_uring in whatever call runs its work, a file handle, a 32-bit call or through an overlay, from working directories of any depth), `TestKernelProbesUnderLoad` (no open and no raw message is missed while more threads than CPUs make them with full preemption, and the status counts the runs that the kernel leaves out beside updates of BPF maps), `TestKernelUnitCapabilities` (the objects load and every probe attaches with the capabilities of the shipped unit and `can_raw` loaded), `TestKernelJailAndBlockAfterAClockStep` and `TestKernelTraceTimeAfterAClockStep` (the VM steps its wall clock: entries still drop at once and end on time, and events carry the present time), `TestKernelFlowPolicyMatchesPrograms` (the agent and the packet programs decide alike about random connections under random policies) `TestKernelTakeOverForwarded` (what the start copies from the kernel's table), `TestKernelImages*` (the program files the kernel recognises, on ext4) and `TestKernelProgramPath` (the path of the program on an event, on ext4, tmpfs and overlayfs, around an `exec`, for a deleted file and from a mount namespace of its own, and `exe_on_host` only where root alone can change the file) `TestKernelProtected*` (the protected set in the kernel; the cases that need a systemd host or `setpriv` skip) and `TestKernelServiceFacts` (the unit of an event's cgroup, on cgroup2 and on a `name=systemd` hierarchy of cgroup v1, the folder and the asked path of a script, that the return of an exec names the file, and that a command PID 1 starts makes a service fresh while a process it adopted does not), `TestKernelProcessFilesHeld` and `TestKernelKillWithoutOwnProc` (the agent reads the files of a process under `/proc` and delivers a Kill at once while the process holds leases on them; without a `/proc` of its own only that Kill waits, for the leases to end or for the next traced call of the process); then the connection and restart scenarios below on a veth pair and `TestVMScenarioAgentKills` (the agent program with trace policies from a stand-in control plane: which opens it kills, and that it spares itself, the WAF agent, sshd and dockerd, also when they load from a slow disk), `TestVMScenarioAgentSSH` (the OpenSSH server and PAM of Debian 13 under Kill policies on the UID calls, on `/etc/shadow` and on the OpenSSH names: logins with a key, as root, with a password, over SFTP and with an `AuthorizedKeysCommand` that outlasts a refresh work, and `unix_chkpwd` started by a user is killed) and `TestVMScenarioAgentLSMDeny` (the same agent with denial on: which calls fail, none for a protected process or for what no policy names, none once the agent stops, is killed or is turned off; on a kernel without `bpf` in its list, `LAB_LSM=lockdown,yama`, that it kills and refuses nothing); `LAB_TESTS` and `LAB_SCENARIOS` choose others; a test without a result or a skipped scenario fails the kernel; about three minutes a kernel with KVM |
| Protected set in the kernel | `WAFIO_TEST_BPF_DIR=build/ebpf go test -count=1 -run 'TestKernelProtected\|TestKernelBTFHasUnitCheckFields' ./internal/ebpf/` | root, objects, cgroup v2 with `/sys/fs/cgroup/system.slice` (a systemd host), a root-owned `sleep` and `setpriv` (util-linux) and room to copy the test binary, on ext4, XFS or btrfs; attaches the fork, exec, exit and the exit programs of `setuid`, `setreuid` and `setresuid` for a few seconds and makes cgroups named `wafio-itest-*`, which it removes |
| Restart, kill and load at the smallest sizes | `WAFIO_EBPF_VM_SCENARIOS=1 WAFIO_EBPF_FLOOR_LOAD=1 go test ./internal/ebpf/integration -run 'TestVMScenarioMapScale\|TestVMScenarioKilledAgent\|TestVMScenarioLastGood\|TestMapFloorLoad'` | root, objects, veth, a disposable VM |

`scripts/ci-local.sh` runs the first three rows (the third only as root). The
VM workflow is run by hand before a release and after a change under
`internal/ebpf`.

A passing compile or trace run does not prove firewall behaviour, kernel kill,
other kernels or architectures, production capacity or the absence of false
positives. Each result holds for the kernel and architecture it ran on.

## Running the agent in a lab

Start a control plane (see the wafio-cp-backend README), create a host in its
dashboard to get a host key, and issue mTLS credentials. Then run the agent as
root with the objects from `build/ebpf`:

```sh
sudo env WAFIO_HOST_KEY=wafh_... WAFIO_AGENT_NAME=lab-host \
  WAFIO_GRPC_SERVER=<control plane>:9090 \
  WAFIO_GRPC_CLIENT_CERT=client.crt WAFIO_GRPC_CLIENT_KEY=client.key WAFIO_GRPC_CA_CERT=ca.crt \
  ./build/wafio-host-agent --interface <nic> \
    --xdp-obj build/ebpf/wafio_xdp.o --tc-obj build/ebpf/wafio_tc.o \
    --trace --trace-obj build/ebpf/wafio_trace.o
```

Use a named lab unit if you run it under systemd, and stop only that unit
afterwards. Never stop sshd, the interface or other services on the machine to
clean up. The private-network tests create their own veth pair, namespace and
pin directory and remove only those.

To see which processes the kernel protects, read the `protected-process
self-check` line in the agent's log first (see "Protected processes" in the
README). It names the map as `trace_protected_tgids`, but `bpftool` cuts map names
to 15 characters, so that name finds nothing: all three protected-set maps show as
`trace_protected` and `bpftool map dump name trace_protected_tgids` fails with
"can't parse name". List them and dump by id:

```sh
sudo bpftool map list | grep -A1 'name trace_protected'
sudo bpftool map dump id <id>
```

The process map is the `hash` with `key 4B value 8B`: keys are process IDs, values
start times in clock ticks.

## Upgrade order

Upgrade the control plane before the host agent: telemetry v2 needs the
control plane's process receipts. A receipt means the batch was accepted for
processing, not that it is stored. Retention and duplicate suppression are
bounded and live in the process, so a restart resets the counters; do not read
a counter reset by an upgrade as zero historical loss.

## Map sizing tests

The agent sizes its preallocated maps by host memory (README, "Memory use and map
sizes"). These tests show what happens at the smallest sizes and when a map is
full.

`TestBPFObjectMapSizes` reads the objects: each sized map declares the ceiling of
the Go sizing table, the egress blocklist is allocated on insert in both objects,
and the jail is a hash map. It needs no privileges.

`TestKernelMapFull*` (`internal/ebpf/map_full_linux_test.go`, BPF_PROG_TEST_RUN)
load the objects at the floor sizes (scale 0.001) and fill each bounded map past
its capacity with distinct sources:

- SYN flood, rate limit and port scan: a source tracked before the fill is still
  dropped; a new source passes with no event, and `state_table_full` and the
  `wafio_state_full` slot both grow; after the entries age and the prune ran, a
  new abuser is tracked and dropped; under SYN pressure the untracked SYNs drop
  and an established flow passes; replies to host-opened flows never reach the
  full rate map.
- Conntrack: twice the floor in spoofed SYN and UDP flows to an allowed port under
  ingress Deny All; then the reply of a real host-opened connection (IPv4 and
  IPv6) passes by socket proof and its entry comes back, an ACK to a denied
  listening port stays dropped, an ACK with no socket stays dropped.
- Socket proof (`TestKernelMapFullReplyProofAtDrops`): in a network namespace of
  the test thread, with a public address on its loopback, a reply that lost its
  entry passes at each drop that replies skip (family-wide block, geo allow mode,
  ingress default deny, rate limit) and gets its entry back; a forged ACK stays
  dropped; a reply that passes anyway runs no socket lookup and writes no entry.
- Jail: filled to the floor, the next add fails with `ErrJailFull`; entries past
  their TTL make room; jailed sources stay dropped.
- Geoip and bandwidth (LRU): an evicted geoip address escapes the reactive geo
  block until it is enriched again; the accounting map accepts any number of
  sources and no verdict depends on it. The sampler reports both at capacity and
  never as full. A conntrack table filled with ended flows is not full either; a
  flood of fresh flows is.
- The entry counter (batch lookup in chunks and the key walk) and the load of XDP
  and TC at the floor and the ceiling sizes through `loadXDP` and `loadTC`, with
  identical shared maps.

The sampler and the coverage warning run on the same maps in these tests.

`TestMapFloorLoad` (`internal/ebpf/integration/map_floor_load_linux_test.go`,
`WAFIO_EBPF_FLOOR_LOAD=1`) runs on a private veth pair, the peer in a network
namespace of a child process of the test binary. At scale 0.001 it tracks an
abuser, sends 150000 packets from distinct spoofed sources (SYN, ACK or a probe of
a port of their own) and loops requests of a legitimate client for 40 s. It passes
when at least 99.9 % of the requests succeed, the abuser is still dropped, the
refused inserts equal `state_table_full`, and entries plus refusals account for the
sources sent. A run takes about 40 s for each of the three checks.

The scenarios in `vm_scenarios_linux_test.go` for map sizing use the same pair, not
the primary interface:

- `TestVMScenarioMapScaleRestartKeepsServerPush`: a connection the host opened to
  a server that only pushes data survives a restart with another scale under ingress
  Deny All, the host sending nothing. It logs the fail-open window, the time without
  an XDP program on the interface.
- `TestVMScenarioKilledAgentRestartAttachesTC` (kernels before 6.6): an agent is
  killed with SIGKILL, the next start removes its stale legacy filters and attaches
  TC.
- `TestVMScenarioLastGoodEgressListAtFloorScale`: 100000 egress entries apply at the
  smallest scale.

Two scenarios in `firewall_protocols_linux_test.go` use the pair too:

- `TestVMScenarioOtherProtocols`: under a default deny in both directions, ping, GRE
  and an ICMP port unreachable pass or drop as each mode for protocols without ports
  says, protocol rules win, and requests to an allowed port work in every mode.
- `TestVMScenarioForgedScanSparesPeer`: a port scan that carries the address of a peer
  is counted and dropped, and the connection open with that peer keeps its data.

The scenarios in `firewall_connections_linux_test.go` make real connections under a
default deny in one direction. The container is a second pair that reaches the first
through the host, without address translation unless a scenario says so. A `FORWARD`
drop policy of the machine stops it, so run them in a VM or a network namespace.

- `TestVMScenarioLostConnectionIsReset`: a client that uses a connection the host
  lost gets the host's reset under egress Deny All.
- `TestVMScenarioTimeWaitPortsReused`: the host closed first, and a client takes the
  ports with an older sequence number: the ACK of the TIME_WAIT socket gets out, and
  the client connects.
- `TestVMScenarioIPv6Neighbours`: each side finds the other over IPv6 with an empty
  neighbour table, in every mode for protocols without ports.
- `TestVMScenarioResetsReachClients`: a refused connection and one the server lost
  fail at once under ingress Deny All, on the host and in a container.
- `TestVMScenarioHalfClosedClientGetsAnswer`: a client that ends its direction first
  gets the whole answer, on the host and in a container.
- `TestVMScenarioAcceptedConnections`: under a default deny in both directions and SYN
  pressure, the packet limit spares an upload to the host and to a published port, and
  the download of a container.

The scenarios in `firewall_restart_linux_test.go` start the firewall as the agent does
(attach, saved policy, forwarded connections, control plane), with `nft` translating
addresses as a container runtime does and Deny All in both directions:

- `TestVMScenarioContainerFlowsSurviveRestart`: a download of a container, a published
  port and a routed container go on through a restart, quiet or in the middle of a
  transfer, on an interface alone and as a member of a bridge or a bond.
- `TestVMScenarioContainerFlowsSurviveKill`: the first two go on when the agent was
  killed.
- `TestVMScenarioRestartKeepsThePolicy`: a connection opened before the restart, while no
  agent ran, or before the policy was back goes on when the policy allows it and ends when
  a port rule, the blocklist or the country refuses it. A client's connection from the time
  without an agent goes on only when its answers may leave.
- `TestVMScenarioTakeOverSparesOpenSessions`: a session on the host and one to a
  container that are open when geo allow mode is set go on after the connections are
  taken over once more under the running agent, also when XDP was detached and put back,
  and a new one from there does not open.
- `TestVMScenarioRestartWithoutControlPlane`: an open connection to a container goes on
  when the agent, which has no control plane, restarts and the local API sets the default
  deny again.
- `TestVMScenarioRestartUnderStreams`: the same for eight connections on which the
  container sends all the while, over IPv4 and IPv6, with refused ones under egress
  allow.

`TestVMScenarioControlPlaneForAgents` (`firewall_agents_linux_test.go`) limits the
control plane to the agents under egress Deny All. Root and the user of a service it
starts in the cgroup of `wafio-waf-agent.service` connect, also right after a restart
of the service, and another user needs a rule. In
`TestVMScenarioControlPlaneForContainers` a routed container connects as any user, one on
the bridge of the interface or with a macvlan of it as root only. Root counts as such
inside a user namespace of the container's own too.

### Running them in QEMU

`scripts/kernel-lab/run.sh` does this for the connection and restart scenarios
(`LAB_SCENARIOS='^TestVMScenarioMapScale'` names others). By hand: the distribution
kernels build veth, `sch_ingress`, `cls_bpf`, address translation, bridge, bond and macvlan as modules,
and the guest is a busybox initramfs with no module tree. Extract those that `run.sh` names from the
kernel package (`linux-modules-*` on Ubuntu, `linux-image-*` on Debian), decompress
them, put them in the initramfs in dependency order and `insmod` them in `init`, with
`ip link set lo up` for the loopback sockets of the socket proof tests and
`ulimit -l unlimited` (kernels before 5.11 charge maps to the memlock limit, as the
unit's `LimitMEMLOCK=infinity` allows). Run the static test binaries
(`CGO_ENABLED=0 go test -c`) as root:

```sh
WAFIO_TEST_BPF_DIR=/objs/ebpf ebpf-kernel.test -test.run 'TestBPF|TestKernel'
WAFIO_TEST_BPF_DIR=/objs/ebpf WAFIO_EBPF_VM_SCENARIOS=1 WAFIO_EBPF_FLOOR_LOAD=1 \
  WAFIO_EBPF_INTEGRATION=1 WAFIO_TRACE_OBJECT=/objs/ebpf/wafio_trace.o ebpf-integration.test \
  -test.run 'TestVMScenarioMapScale|TestVMScenarioKilledAgent|TestVMScenarioLastGood|TestMapFloorLoad|TestTraceOpenResultPendingFull'
```

### Results

Run on QEMU with KVM (2 vCPUs, 1.5 GB), objects built with clang 18, root. The runs
predate the removal of BPF-LSM: the guests booted with `lsm=capability,bpf` and the
counts include its tests. "Kernel tests" is `TestBPF*` and `TestKernel*` of
`internal/ebpf` (the object, verifier, budget, packet and map full tests);
"scenarios" is the three scenarios above, `TestMapFloorLoad` and the two
`TestTraceOpenResultPendingFull*` tests.

| Kernel | Kernel tests | Scenarios and load test | Fail-open window |
|---|---|---|---|
| 5.10.0-43 (Debian 11) | 84 pass, 2 skip | 6 pass | 1.1 s |
| 5.15.0-160 (Ubuntu 22.04) | 84 pass, 2 skip | 6 pass | 1.3 s |
| 6.1.0-47 (Debian 12) | 85 pass, 1 skip | 6 pass | 1.1 s |
| 6.8.0-110 (Ubuntu 24.04) | 85 pass, 1 skip | 5 pass, 1 skip (TCX: nothing to clean up) | 1.2 s |

The skips are tests that need a newer kernel feature, and the kill scenario on 6.8.
The XDP verifier accepts `bpf_sk_lookup_tcp` and the TC verifier accepts the
allocate-on-insert egress map on all four kernels. The verifier log counts these
processed instructions (limit 1,000,000; `TestBPFFirewallVerifierBudget` warns at
600,000, a tenth above the highest):

| Kernel | `wafio_xdp_v4` | `wafio_xdp_v6` | `wafio_tc_egress` |
|---|---|---|---|
| 5.10.0-43 and -46, 6.1 | 357241 | 306835 | 479122 |
| 5.10.0-30, 5.15.0-91 and later | 465083 | 322447 | 450891 |
| 5.15.0-25 | 442616 | 374444 | 485654 |
| 5.15.0-72 | 483151 | 414257 | 548371 |
| 6.8 | 202307 | 268352 | 362519 |
| 6.12 | 206863 | 202246 | 249725 |
| 6.17 | 225893 | 205508 | 295889 |
| 7.0 | 241903 | 214861 | 331948 |

The same tests also pass on kernel 6.17 (the build host, as root).

The verifier counts these processed instructions for the open, openat, openat2 and creat
programs of `wafio_trace.o`, the highest of each kind, and for `trace_opened_file` (the
tests allow 500,000). `trace_refused_create` takes up to 219,000, the two programs for
32-bit calls up to 110,000, the four for file calls through io_uring up to 13,000, every
other program of that file up to 7,100, and the largest of `wafio_lsm.o`,
`wafio_lsm_rename`, up to 60,000.

| Kernel | Exit | Tracepoint entry | Kprobe entry | `trace_opened_file` |
|---|---|---|---|---|
| 5.10.0-30 | 183515 | 185596 | 189161 | 221951 |
| 5.10.0-43, 5.10.0-46, 6.1.0-59 | 157948 | 159324 | 161941 | 194525 |
| 5.15.0-25 | 202914 | 204134 | 206837 | 215510 |
| 5.15.0-72 | 202914 | 204936 | 208449 | 219111 |
| 5.15.0-160, 5.15.0-217 | 183515 | 185596 | 189161 | 221927 |
| 6.8.0-163 | 143841 | 145395 | 147240 | 155881 |
| 6.12.122 | 163972 | 165551 | 167396 | 176031 |
| 6.17.0-42 | 163991 | 166014 | 167425 | 176164 |
| 7.0.0-56 | 164035 | 166065 | 167479 | 176182 |

The load test, on every kernel: 2000 of 2000 legitimate requests in each of the
three runs, the tracked abuser dropped, and for each map 133618 or 133619 refused
inserts plus 16384 entries for 150000 spoofed sources plus the real ones.

The fail-open window is the longest time without an XDP program on the interface
during a restart (stop, then start). The old programs detach first, so the window is
the time to create the maps, load and verify the new objects and attach them. It
does not depend on the map size at these sizes.

Memory the kernel reports for the maps of the firewall objects after the load (the
sized ones, then all of them), against the estimate of the sized ones:

| Kernel | Smallest scale | Full scale | Estimate |
|---|---|---|---|
| 6.8, 6.17 | 20 MiB of 23 MiB | 158 MiB of 161 MiB | 20 and 152 MiB |
| 5.10 | 20 MiB of 79 MiB | 159 MiB of 218 MiB | 20 and 152 MiB |

Kernels 5.15 and 6.1 report 11 and 83 MiB for the sized maps: the per-map figure of
those kernels is an approximation that leaves out part of the preallocated
elements. On 5.10 the allocate-on-insert maps are charged at their full capacity,
which is why its total is larger. The trace maps add 4.9 MiB at the smallest scale
and 19.5 MiB at full scale (the ring and `trace_open_pending`). The README table
lists the totals by host memory.

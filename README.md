# wafio-agent-host

[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/16870/badge)](https://www.bestpractices.dev/projects/16870) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/Wafio/wafio-agent-host/badge)](https://scorecard.dev/viewer/?uri=github.com/Wafio/wafio-agent-host)

This repository is one part of [WAFio](https://github.com/Wafio/wafio). Start there to install WAFio, to see the releases, or to report a problem when you do not know which part it is in.

The Wafio host agent. It runs as root on one Linux host and does two things:
an eBPF firewall (XDP and TC programs for L3 and L4 filtering, block and allow
lists, geo rules, rate limits) and runtime security tracing (syscall events,
process attestation, kill policies). It reports to a Wafio control plane over
gRPC with mutual TLS. It does no HTTP inspection: that is the WAF agent.

## Place in the platform

| Repo | Contents |
|---|---|
| wafio-cp-backend | Go control plane, migrations, `shared/` module |
| wafio-cp-frontend | SvelteKit dashboard |
| wafio-agent-waf | Rust WAF agent |
| **wafio-agent-host (this repo)** | Go host agent, BPF C |
| wafio-portal | wafio.cloud site and blog (SvelteKit), portal API (Go) (private) |
| uddin-lang-rs | Rust uddin interpreter |
| wafio-release | installers, release bundle layout, release and publish scripts (private) |
| wafio-docs | internal notes (private) |

The agent protocol (`shared/proto/agent/v1` and the generated `shared/agentpb`),
the firewall and trace policy model and a few helpers come from
`github.com/wafio/wafio-cp-backend/shared`. A protocol change starts there.

## Requirements

- Go toolchain from `go.mod` (`go 1.27.0`, `toolchain go1.27.5`).
- To run: Linux x86_64, kernel 5.10 or later with BTF (`/sys/kernel/btf/vmlinux`),
  root or the capabilities listed under "Capabilities".
- To build the BPF objects: `clang`, `llvm` and `libbpf-dev` on Linux, or Docker.
- For the gates: `golangci-lint`, and `gitleaks` or Docker.
- `go.mod` requires `github.com/wafio/wafio-cp-backend/shared v0.7.0`, which `go`
  fetches from the public wafio-cp-backend repository. To change `shared` and this
  agent together, check out wafio-cp-backend next to this repo and use an untracked
  workspace that replaces the module (`go.work` is in `.gitignore`):
  `go work init . && go work edit -replace github.com/wafio/wafio-cp-backend/shared=../wafio-cp-backend/shared`.
  A `use` line is not enough: Go still looks up the version `go.mod` names.

## Build

The agent only builds and runs on Linux (the loader and the tracer carry
`//go:build linux`). Build and test on a Linux machine.

```sh
scripts/build-ebpf.sh                    # build/ebpf/wafio_{xdp,tc,trace}.o
CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o build/wafio-host-agent ./cmd/wafio-host-agent
```

`scripts/build-ebpf.sh` uses `clang` when it is installed and falls back to a
pinned `ubuntu:24.04` container. It pins `-mcpu=v1`: newer clang versions default to
CPU v3, whose atomics kernels before 5.12 reject. The objects are CO-RE, so one
set loads on any kernel from 5.10 with BTF.

## Test

```sh
scripts/ci-local.sh
```

`scripts/ci-local.sh` runs on Linux and covers: secret scan (gitleaks), a check
that no agent files, tracker IDs or planning-doc references are tracked,
`golangci-lint`, `go build`, `go vet`, `go test`, `go test -race`, `govulncheck`,
the BPF object build, and as root the kernel verifier tests. With Docker the
objects are built in the container a release uses; without it with this
machine's `clang`, which the summary says. The kernel scenarios that change a
machine's firewall run only in VMs: see `docs/lab.md` and
`.github/workflows/ebpf-vm.yml` (manual dispatch).

## Run

The agent needs a control plane (agent gRPC on `:9090`), a host key from the
dashboard (Hosts, Add host) and mTLS credentials (Credentials). Example from a
checkout, as root:

```sh
sudo env WAFIO_HOST_KEY=wafh_... WAFIO_AGENT_NAME=my-host \
  WAFIO_GRPC_SERVER=<control plane>:9090 \
  WAFIO_GRPC_CLIENT_CERT=/etc/wafio/certs/host/client.crt \
  WAFIO_GRPC_CLIENT_KEY=/etc/wafio/certs/host/client.key \
  WAFIO_GRPC_CA_CERT=/etc/wafio/certs/host/ca.crt \
  ./build/wafio-host-agent --interface eth0 \
    --xdp-obj build/ebpf/wafio_xdp.o --tc-obj build/ebpf/wafio_tc.o \
    --trace --trace-obj build/ebpf/wafio_trace.o \
    --geoip-db /etc/wafio/security-data/geoip/country.mmdb
```

- Local API: `127.0.0.1:18089` (`--listen`). Every route except `/healthz` needs
  the per-start token written to `/run/wafio-host-agent/host-agent.token` (root
  only). `/run/wafio/host-agent.token` holds a token that opens only the IP-jail
  push, for the group of `WAFIO_LOCAL_API_JAIL_TOKEN_GROUP` (or of
  `WAFIO_LOCAL_API_TOKEN_GROUP`, which the installers set to `wafio` for the WAF
  agent). A push with that token never ends a jail earlier. It refuses
  link-local, multicast and broadcast addresses
  (`400 JAIL_ADDRESS_NOT_A_CLIENT`). With a token file,
  `--local-api-token-group` or another group set by hand, the full token is not
  moved: it stays at that file (default `/run/wafio/host-agent.token`), and the
  jail token is `host-agent-jail.token` beside it.
- The IP jail is meant for the client addresses the WAF agent sees. An entry made
  with the jail token drops what a jailed address starts. The host still gets the
  answers to what it started itself, so a jailed DNS server, database or backend
  keeps answering: TCP of connections this host opened, and UDP replies to its own
  datagrams, except to port 443 (HTTP/3) and except on a flow that the jailed
  address began, such as a tunnel with the same port on both sides. Path MTU messages and the DHCP answer
  the host waits for pass too (IPv6 neighbour discovery passes every list). Answers of
  the other protocols (ping, SCTP, GRE, ESP, AH) are dropped, also when this host started
  them: put a tunnel peer on the allowlist. An entry made with the
  full token drops all of it, as a blocklist entry does (not the control plane's
  replies), so use one, or the dashboard blocklist, for an address this host must
  not talk to.
- With connection tracking off the firewall cannot tell an answer, and a jail
  entry drops replies too. What a server or a peer starts towards this host (a load
  balancer, a monitoring system, your SSH client, a tunnel without ports such as
  ESP or GRE) is jailed like any client. Keep those in the IP allowlist: an entry
  without ports passes before the jail. A family-wide entry (`0.0.0.0/0`, `::/0`)
  does not protect them, and an entry with ports only protects what is sent to
  those ports.
- Metrics: set `WAFIO_METRICS_ADDR=127.0.0.1:9100` to serve `/metrics` (a loopback
  address only; anything else stops the start).
- GeoIP database: `wafio-host-agent fetch-data --dir /etc/wafio/security-data`
  downloads the country database (DB-IP by default, MaxMind with a key).
- Lab setup and what each test level proves: `docs/lab.md`.

In production the installer from wafio-release installs the bundle, the
systemd unit and the env file. A manual install is the same steps: create the
`wafio` group (`useradd --system --no-create-home --shell /usr/sbin/nologin wafio`),
put the binary in `/usr/local/bin`, the objects in `/etc/wafio/ebpf/`, the
credentials in `/etc/wafio/certs/host/`, copy `deploy/systemd/host-agent.env.example`
to `/etc/wafio/host-agent.env`, copy `deploy/systemd/wafio-host-agent.service` to
`/etc/systemd/system/`, then `systemctl enable --now wafio-host-agent`.

## Configuration

`wafio-host-agent --help` lists the flags. Most have an environment variable
(`WAFIO_*`), so the systemd unit keeps the host key off the command line, where
every local user could read it in `/proc/<pid>/cmdline`. The unit reads
`/etc/wafio/host-agent.env`; `deploy/systemd/host-agent.env.example` documents
every key.

The agent refuses to start on a non-Linux system, with both `--ebpf` and
`--trace` off, or with an invalid protected-process entry.

| Flag (environment variable) | What it sets |
|---|---|
| `--host-key` (`WAFIO_HOST_KEY`) | The host's key from the dashboard. The variable keeps it off the command line |
| `--agent-name` (`WAFIO_AGENT_NAME`) | Name shown in the dashboard; default the host name |
| `--grpc-server-name` (`WAFIO_GRPC_SERVER_NAME`) | Name checked in the control plane's gRPC certificate; default the host of `--grpc-server` |
| `--grpc-client-cert`, `--grpc-client-key`, `--grpc-ca-cert` (`WAFIO_GRPC_CLIENT_CERT`, `_CLIENT_KEY`, `_CA_CERT`) | PEM files of the mTLS credential |
| `--local-api-token-file` (`WAFIO_LOCAL_API_TOKEN_FILE`) | Where the local API token is written |
| `--local-api-jail-token-group` (`WAFIO_LOCAL_API_JAIL_TOKEN_GROUP`) | Group that may read the jail-push token; default that of `--local-api-token-group` |
| `--protected-processes` (`WAFIO_PROTECTED_PROCESSES`) | More program names that Kill policies never terminate |
| `--protected-exe-paths` (`WAFIO_PROTECTED_EXE_PATHS`) | More program paths that Kill policies never terminate |
| `--server-require-https` (`WAFIO_SERVER_REQUIRE_HTTPS`) | Push to `--server-url` over https only, or http to a loopback address |
| `--agent-api-key` (`WAFIO_AGENT_API_KEY`) | No effect; kept so that old unit files still start |
| (`WAFIO_TRACE`) | `false` turns tracing off; read by the systemd unit |
| `fetch-data --maxmind-key` (`WAFIO_MAXMIND_LICENSE_KEY`) | MaxMind GeoLite2 license key; without one DB-IP is used |
| `fetch-data --force` | Downloads again when the file is there |
| `fetch-data --only` | `geoip-country` (alias `geoip`) |
| `fetch-data --profile` | Only `host-agent`, the default |
| `lsm --env-file` | The agent's environment file; default `/etc/wafio/host-agent.env` |

### Capabilities

The unit runs as root with `CAP_BPF CAP_NET_ADMIN CAP_SYS_ADMIN CAP_PERFMON
CAP_KILL CAP_SYS_RESOURCE CAP_SYS_PTRACE` and `LimitMEMLOCK=infinity` (kernels
before 5.11 charge BPF maps to the memlock limit). `CAP_KILL` is for enforcement
across users. `CAP_SYS_PTRACE` lets the agent read `/proc/<pid>/exe` of root
daemons to protect them; without it only PID 1 and the agent are protected.
`CAP_SYS_ADMIN` also lets the agent mount a procfs of its own, attached
nowhere, and read the files of processes through it. Where that fails, it logs
so once, `proc_own_mount` is false in the trace status, and the Kill of a process
that keeps its files under `/proc` from being read comes at its next traced call.
A process that makes none is killed once they can be read. That takes
`fs.lease-break-time` (45 s by default), and has no limit for a process that holds
them again each time. At most 4096 processes are waited for at a time. The other
Kills do not wait for them.

### A firewall that does not start, or loses a hook

A failed start of the firewall does not stop the agent. Tracing, the control
connection and the local API go on. The agent tries the firewall again after 5
seconds, then twice as long each time up to a minute, for as long as it runs.
The log names a reason once, and again after an hour if it is still the same.
The status sent to the control plane says that the firewall is not running, why,
and when the next try is (`down_reason`, `next_retry_at` and a coverage note).
When three loads in a row fail in a way that the next would repeat (a kernel
without the feature, a damaged object file, a driver that refuses the MTU), the
objects are loaded once in ten minutes, and at once when the files, the
interface or its MTU change.

With `--xdp-mode auto`, a driver that refuses the program in native mode gets it
in generic mode, and the status reports `skb`. A mode set by hand is kept.

While the firewall runs, the agent checks every 5 seconds that its hooks are
still attached. A detached hook is attached again and the others stay as they
are. A hook that keeps being detached, or cannot be put back, is tried less
often, down to once a minute, each hook on its own, and the status says why.
When the interface was removed or made again, the firewall starts again on the
new one. A program that is not the agent's is left on its hook, and the status
names it. XDP is not attached again over a policy in force that would close SSH.

A firewall that starts late does what a start of the agent does: it restores the
saved policy with the same SSH check, takes over the connections the host
forwards, and then gets the current policy from the control plane. A host whose
firewall did not start at boot can therefore begin to enforce its saved policy
later, without a restart.

### SSH ports in the lockout check

The agent refuses a firewall state that drops ingress by default without a
permanent ALLOW rule for SSH, and one SSH port must be allowed. A listener is an
SSH one when an `sshd` or `dropbear` process holds it, or when systemd holds it
for socket activation, on 22 or on a port that an `ssh*.socket` unit names. The
ports of sockets that root owns count. When root owns none, those of other users
count, beyond loopback when there is one, and a state that closes 22 then gets
the warning `SSH_PORT_ASSUMED`. With no SSH listener at all, the port is 22.
While only a systemd socket listens and no SSH daemon of root holds a port, 22
counts as well, with the warning `SSH_PORT_ASSUMED`.

With `--grpc-server` set, the agent restores the saved policy at start, before it
sets up the stream and also when it cannot (a certificate file that cannot be
read). It looks the control plane up first, but goes on after 250 ms without an
answer; an egress Deny All then
allows DNS until the address is known. When HTTP push stands in for the stream,
the address and port of `--server-url` pass the firewall too. Where the URL
names a host, an egress Deny All keeps DNS allowed for as long as push stands
in, and the name is looked up again for each new connection. If this check refuses the policy, but it
allows a port that an `sshd` or `dropbear` process listens on (22 when none
does), it is restored all the same and the log says which port to allow.

A change to a running firewall that fails this check is refused, with one
exception. It is applied, and the log names the port, when an SSH listener was
found, the policy in force is enforced and drops by default, that policy does
not open the port either, and the change either

- keeps open another SSH port that is open now, such as a user's `sshd` beside
  root's, or
- without such a port, keeps every rule that lets an SSH port in and every
  allowlist entry, starts or lengthens no rule that drops an SSH port, and makes
  geo allow mode no tighter.

In both cases the change must add no block wider than an IPv4 /8 or an IPv6 /16,
except an egress block of a whole family, which lets SSH replies through, and it
must not grow the blocks to half an address family. The check compares rules. It
does not know which address you administer from, so read a new block or drop
rule as you would with no check at all. In this state the agent also reports the
open SSH ports to the control plane, so that the policy can still be edited
there.

The listeners are read again for each change, except a block of single
addresses, which uses a reading at most a minute old.

### Kill with BPF-LSM

Off by default. Turned on for a host, from the dashboard or on the server, and
where the kernel runs BPF-LSM (`bpf` in `/sys/kernel/security/lsm`), a
Kill policy also fails the operation with `EPERM` before it takes effect: an
exec, an open (including the creation of an `O_CREAT` open and a truncation),
an unlink, a rename, a chmod or a chown, a connect or a send to an IPv4
address or, over IPv4 and IPv6, to a port, a `socket()` call, a module load or a
`bpf()` call. The kill still follows. A policy goes into the kernel only when
the kernel can match it exactly: process names as whole names, absolute path
prefixes, a user, one IPv4 address, up to 8 ports, and a minimum severity no
higher than the lowest severity of the event. A policy on event types and
severity alone denies through the SIGKILL its kernel rule sends. Every other
Kill policy, and every Kill on a kernel without BPF-LSM, kills without denying.
A policy denies only while the trace configuration exports its event, never
for kernel threads, PID 1, the agent or a protected process.

The denial reaches a little further than the kill, on purpose, to close ways
around a policy: paths are the ones the kernel resolved, an exec of a script
also checks its interpreter, an `execve` policy also covers `execveat`, a
`sendto` policy also covers `sendmsg` with a destination and an `AF_UNSPEC`
destination, an `openat` policy also covers `truncate()` and `mknod()` and
refuses an exec of a file it names, an `unlink` policy also covers `rmdir()`, a
`rename` policy also checks the new name, so a file cannot be moved over a path
it names, and `chmod` and `chown`
policies also cover `fchmod()` and `fchown()`. With full coverage a `rename` policy
also denies `link()`, by the name of the file and of the link, and `symlink()`, by the
name of the link, and a path of more than 255 bytes is matched by its first 255 bytes.
What io_uring or a 32-bit program does is denied for every policy, and killed for one
with full coverage, except the calls that only alert (see "Coverage of a policy"). A
refused call leaves its event like one that succeeds, except those that the trace does
not record at all (see "What the trace records"). A connection by a send with
`MSG_FASTOPEN` is a send here: a `sendto` policy denies it, and a `connect` policy with
full coverage kills for it without denying it.
A protected process is
recognised by the kernel's protected set
only, which can lag a new process by up to 5 seconds.

The dashboard turns it on and off while the agent runs (Runtime security, tab
Agent, "Kill blocking"). Kills go on during the change, and nothing is refused
before the agent has written the policies into the kernel. When a later write
fails, on a host short of memory for example, the agent tries again every second,
`lsm_state` says `failed`, and no Kill policy refuses until the newest ones are
written; when only the switch to them fails, or the wait for the calls that still
read the tables from before, the ones in force stay so, and `lsm_state` says
`failed` until the newest are.
Turning it off ends the refusals at once and detaches the kernel part with its
counters; a kill chain that waits for its last step still kills when it completes.
The change waits up to a second for the kernel. When loading or detaching the
kernel part takes longer, the status and other policy changes go on meanwhile, and
`lsm_state` says `off` until it is loaded.
A kernel before Linux 5.13, such as Debian 11's 5.10, attaches
the probe for refused messages only once, so there it stays until the agent restarts, and
each write to a socket costs about 0.1 microseconds more. The host's own setting decides
until somebody used the switch, and a host that says off cannot be turned on from there:

| `WAFIO_LSM_DENY` on the host | nobody chose in the dashboard | on in the dashboard | off in the dashboard |
|---|---|---|---|
| not set | off | on | off |
| `1` (`lsm enable`) | on | on | off |
| `0` (`lsm disable`) | off | off, the host forbids it | off |

The flag `--lsm-deny` counts as `1` and `--lsm-deny=false` as `0`. A flag wins
over the variable, so `lsm disable` does not stop a unit that passes the flag.
The agent does not save the dashboard's choice: after a restart the control
plane sends it again, ahead of the policies.

A change of the policies does not interrupt the refusals. Each operation is judged by the
policies from before the change or by those from after it, never by a mix, and one that
both refuse is refused throughout. A second change right after the first waits until the
checks that were running have ended, mostly some milliseconds, and the newest policies
count. `lsm_policy_ids` names the ones in force.

On the server, as root:

```sh
wafio-host-agent lsm status    # kernel LSM list, GRUB setting, WAFIO_LSM_DENY
wafio-host-agent lsm enable    # adds bpf to the kernel's LSM list at boot when missing, sets WAFIO_LSM_DENY=1
wafio-host-agent lsm disable   # sets WAFIO_LSM_DENY=0, restarts the agent, removes the GRUB setting
```

`enable` writes `/etc/default/grub.d/99-wafio-bpf-lsm.cfg` with the list the
kernel runs now plus `bpf` (`lsm=` replaces the whole list, so AppArmor and the
others stay) and runs `update-grub`; reboot afterwards. A kernel that already
runs BPF-LSM needs no reboot: use the dashboard, or restart the agent after
`enable`. Hosts that do not boot through a Debian or Ubuntu GRUB configuration
get the `lsm=` value to set by hand. The setting itself is `--lsm-deny` or
`WAFIO_LSM_DENY` in `/etc/wafio/host-agent.env`.

`disable` runs `systemctl try-restart wafio-host-agent.service`, so the denial
ends without a reboot, also when the control plane is away. An agent that hangs
keeps denying until systemd kills it, after its stop timeout (90 seconds by
default). Kills pause while the agent restarts. An agent that stops ends the denial
before it takes its probes off.

If a policy is too wide and the agent reaches the control plane, turn blocking
off in the dashboard or disable the policy. If it does not, restart the server:
the agent starts with no Kill policy. Where root can start no program at all,
`lsm disable` cannot run either.

- The kernel opens the file of a fanotify event for its reader, a virus scanner
  for example, inside the reader's `read`. That is no call of the reader, so a
  file it only reads is not refused. A scanner that opens its files for writing
  or reads its events through `io_uring` belongs in
  `WAFIO_PROTECTED_EXE_PATHS`: else its file is refused, and with permission
  events the watched open fails too. An `O_PATH` open by the listener itself can
  be enough for its event, as on 5.11; a process with `CAP_SYS_ADMIN` can
  bind-mount around a path policy in any case.
- Exec and open need kernel 5.11 or later (`bpf_d_path`); chown needs 6.1 (its
  hook takes the user and group by value); the other hooks load from 5.10.
- Creation, truncation, unlink, rename, link, chmod and chown match the path from the
  root of the process's mount namespace: a chroot does not shorten it, unlike
  exec and open.
- A raw or packet socket sends without `connect()` or an addressed send, so a
  destination-address policy does not stop it. A Kill policy on the `socket`
  event for the process does.
- Ubuntu and Debian 11 kernels leave `bpf` out of the list by default; Debian 12
  and 13 kernels include it.
- The trace status reports `lsm_state` (`active`, `off` when the kernel could
  but blocking is not turned on, `kernel_lacks_bpf` when the kernel did not start
  with BPF-LSM, `kernel_unsupported` when it was built without it, `failed` when
  the kernel part did not load, which the next push that says on tries again, or
  when a later write to it failed and is being tried again,
  ...), `lsm_host_off` (the host says off), `lsm_candidate_ids` (Kill policies the
  kernel could match, also while blocking is off), `lsm_policy_ids` (Kill
  policies that deny in the kernel), `lsm_denied` (operations they denied),
  `lsm_denied_killed` (operations denied because SIGKILL was already pending) and
  `lsm_unsure` (operations with a condition the kernel could not check, such as a path
  through more than 32 directories, or one of more than 255 bytes that a policy with
  standard coverage names: not denied for it, and the kill path decides on their event).
  The dashboard shows them as Kill blocking on the host's Agent tab and as
  "Blocks, then kills" or "Kills only" next to each Kill policy.

### Coverage of a policy

A policy has a coverage (`enforcement_coverage`), whatever its action. With
`standard` it matches the calls in the first column of the table in
[What the trace records](#what-the-trace-records), and `match_filename` against the
path the event carries. A policy without the field, or with a value the agent does
not know, is `standard`. With `full` it matches the same action done another way as
well:

- the calls in the second column of that table;
- an open by the path of the file it reached. `/usr/lib/ssl/certs/x` is a link to
  `/etc/ssl/certs/x` on Debian, so a policy on `/etc/ssl/` matches it, and the log entry
  (alert, Simulate and Kill) names both: the path the program used, then
  `[reached /etc/ssl/certs/x]`;
- both names of a rename or a link, and the name of a symlink;
- a path of 256 to 510 bytes to its end;
- a path below `/proc/self/root`, read without that prefix;
- a chown by a path that starts from a directory descriptor;
- a program started as `./program`, below the directory it was started from.

A Kill policy kills for these, and for what `standard` matches as before. For what
follows it only records an alert, and the log entry says so:

- a writable and executable `mmap`, a `dup2` of a socket onto standard input, and the
  first 32-bit system call of a program: ordinary programs make them;
- `tkill`, which names a thread that can be the caller's own;
- a `chmod`, `chown` or set-ID call of a 32-bit program, and a `socket`, `bind` or
  `listen` through io_uring;
- a path whose directory is not known: a relative path of a process that has exited,
  or a path below `/proc/self/cwd` or `/proc/self/fd`;
- a path written with `..` behind a directory, which may step back over a symlink;
- a relative program path without a recorded directory, because the directory is
  very deep or the program has more than four arguments. It is joined to the
  directory of the process when the file there is the program that runs. Otherwise
  only its file name is known, so `./payload` run from any directory can match a
  policy that names `/usr/bin/payload`;
- the text of a symlink;
- a path or address the kernel could not read from the process;
- a file the kernel opened for a program that did not ask for it: for the reader of a
  fanotify event, or for the core dump of a dying process;
- a file whose path is not known: one opened by a handle after its directory left the
  memory, or one more than 1,023 bytes or about 60 directories deep. Every policy that
  names a file for an open records these.

An open is certain however its path was written when the kernel named the file. It does
not when the open failed or used `O_PATH`. The event keeps the first 255 bytes of that
path, which starts at the root of the mount namespace, also in a chroot. The same file has
another path behind a hard link, a bind mount or a second mount of its file system, and a
policy that names the first path does not match it there. The kernel names files only while
a policy with full coverage can match an open, which then costs about 1 microsecond more.

An open with `O_CREAT`, through io_uring or of a 32-bit program, can leave more than one event
when a security module does not let it create files there. The kernel asks the module before
it looks for a name that it has not cached, and then opens the file that it finds: two events,
or three behind a symbolic link, one for the name of the link and two for the file. A Kill
policy logs a kill for each that it matches. A correlation chain of the control plane that
counts opens can count such an open more than once; it only alerts.

A relative exec path stays as the process wrote it in the event, which also carries
the directory. Correlation chains are the same for both coverages. BPF-LSM denies links
and operations on paths of more than 255 bytes for a policy with full coverage only (see
[Kill with BPF-LSM](#kill-with-bpf-lsm)).

### Correlation chains that kill

A correlation chain of the project set to kill (dashboard: Correlation chains,
"Kill on completion") runs on the agent as well as at ingest. The control plane
sends the agent its enabled kill chains (Hello feature `correlation_enforcement`,
command `trace:correlation`; older agents never get them). The agent feeds its
own events to the same engine as ingest:

- The event that completes a chain gets its process killed, through the same
  path as a Kill policy: the protected set is checked first, then a verified
  pidfd SIGKILL. The enforcement log names the chain (mode `correlation`).
  A userspace kill entry, of a chain or a Kill policy, is sent with its signal
  outcome: it waits up to 2 seconds for it, and entries after it wait too.
  An entry sent without its outcome (past those 2 seconds, or a deferred
  kernel request) has signal outcome `requested`; the outcome then arrives as
  a separate `deferred_outcome` record with the same name, chain or policy.
  When the agent stops, it sends what is still queued in a last batch and
  waits up to 3 seconds for the control plane's receipt.
  When an arm (below) refused the step that completed the chain and the
  process exited before the kill reached it, the entry has signal outcome
  `blocked` and counts as a success: the step did not happen and nothing was
  left to kill.
- The agent classifies each event as ingest does before correlating (paths,
  lineage, the detection rules its forward filter holds) and leaves out the
  events ingest suppresses. Fields the agent adds only when it sends an event
  (container details) are missing at that point, so a detection rule on them
  does not apply on the agent.
- When a chain reaches its last stage but one and Kill blocking is on, the
  agent arms the last step in BPF-LSM for the process or the cgroup, until the
  stage's window (counted from the event) ends: an exec, a connect or send
  (only to a public address when the stage names `dest_scope` public), an open
  and so on fail with `EPERM`. The arm goes when the chain restarts or moves
  on, and when that chain changes or is removed. A chain that completes keeps its arm
  for one more second: the step that completed it is traced when its syscall
  starts, so the agent can read it before that syscall reaches its LSM hook. A last stage the kernel cannot
  hold to its meaning (a filename or address condition, the process name of a
  cgroup chain) is not armed, nor is a protected process or the root cgroup;
  the kill on completion still applies. A step that comes before the BPF-LSM
  programs are loaded, at a start or while blocking is being turned on, is not
  refused by the LSM hook; the kill on completion still follows.
- An arm reaches the last step only after the agent has read the event before
  it, usually within milliseconds.
- A process entity correlates one process (its PID and start time): a shell
  that runs each command in a child does not complete such a chain, and the
  arm holds that one process only. Use the cgroup entity for a service.
- A project has at most 64 enabled chains set to kill, each at most 16 KiB as
  sent to the agents; the control plane refuses a save past either limit. An
  agent leaves out a chain it cannot read and runs the others.

The trace status reports `correlation_rules`, `correlation_kills`,
`correlation_arms` and `lsm_denied_armed`.

### When a Kill starts to apply

The agent reads an event a moment after it happens, on a loaded host a few
seconds after. It kills for an event when the Kill policies in force now kill
for it and the ones in force when it happened did too, whichever policy that
was. So an edit that keeps an act forbidden still kills for it: an added path or
event type, another order, a new ID, a set that was rolled back. An event that a
Kill policy covers now but none did when it happened kills nothing and is logged
as an alert that says so, once a minute for a process and policy. That includes
an event from before the first set after the agent starts. A disabled or deleted
policy kills no more. An open that waited, on a FIFO for example, is judged by
when it returned. The agent keeps up to 1024 changed versions of Kill policies
for 10 minutes. A repeated push adds none, and an event older than what is kept
is logged, not killed.

The kernel sends an open to the agent as it starts, before its result is known,
when a Kill policy on `openat` may match it. It compares the process name and the
user with each such policy, and also the severity and the path when the policy
has `standard` coverage and the path is absolute, ASCII and free of `.`, `..` and
doubled or trailing slashes. A Kill policy with only a path and no minimum
severity therefore still has every relative open sent this way and stored without
a result. A process name or a user in the policy narrows that.

A change to a kill chain starts that chain over; the others, and one that only
got a new name, keep the steps they have and their arms. An event from before a
chain was added or changed is a step only of the version of its time. A version
that is no longer in force completes only when all its steps are read after the
change: it kills if a chain in force is alike in all but name and ID, is logged
as an alert if its chain has changed, and does nothing if its chain was disabled
or deleted.
So a chain does not complete when it changed between two of its steps. The
replaced versions of the last 10 minutes are kept for this, at most 64 sets.
The kernel rules and BPF-LSM act while the call runs.

### Protected processes

Kill policies never terminate a protected process. The built-in set is `sshd`
(including `sshd-session` and `sshd-auth`), `systemd`, `systemd-executor`,
`systemd-journald`, `containerd`, `dockerd`, `kubelet`, `nginx` and
`unix_chkpwd`, the password helper of PAM, each counted only when it runs the
host binary as root, the WAF agent, systemd-networkd and Tencent Cloud's
security agent. For the three OpenSSH programs, real and saved
UID 0 are enough: they read a user's key files and wait for an
`AuthorizedKeysCommand` with another effective UID.
The three OpenSSH programs also count as the account `sshd` of the host, which
talks to a client until it has logged in. The agent reads that account from the
host's `/etc/passwd`, or from `/usr/lib/passwd` when the first has none; an
account that only systemd userdb or a directory service knows is not found, and
its processes do not count. Such a process counts only under an OpenSSH process
that runs as root and passes these checks, and where the agent may not read its
environment only with `fs.suid_dumpable=1`. A session that runs as the user who
logged in does not count, so a policy that names `sshd` or `sshd-session` for
any user still ends sessions.

PAM starts `unix_chkpwd` as root to check a password for OpenSSH, and newer PAM
does so for `sudo`, `su`, `passwd` and `login` too. A Kill policy on a read of
`/etc/shadow` does not end that helper, and one that a user starts, which has
the user's real UID, is still ended. Kill blocking and the rules that the kernel
kills by itself know only the processes in the kernel's protected set: the
helper of OpenSSH is in it from its `fork`, the helper of `sudo`, `su`,
`passwd` or `login` is not yet there when it reads the file.

Such a policy therefore still breaks `sudo`. With the older PAM of Debian 12 and
Ubuntu 24.04, `sudo`, `su` and `passwd` read `/etc/shadow` themselves and are
killed. With Kill blocking on they fail with every PAM, and the right password
looks wrong. Use Alert, narrow the policy to a process name or a user ID, or add
the paths of the three programs to `WAFIO_PROTECTED_EXE_PATHS`. The paths help
only while Kill blocking is off, and they protect the programs for every user.

For `nginx` that is the master process: its workers, the cache manager and the
cache loader lose the mark when they switch to the configured user. The WAF
agent is matched by
the exact path `/usr/local/bin/wafio-waf-agent` (the unit installer) or
`/opt/wafio/wafio-waf-agent` (the installer in the WAF agent bundle) and counts
only inside its own unit, the cgroup `/system.slice/wafio-waf-agent.service`: it
runs as a service account and reads key and library paths from its own
configuration, so the path alone would let any local user run the binary and be
trusted. systemd-networkd is matched the same way, by
`/usr/lib/systemd/systemd-networkd` or `/lib/systemd/systemd-networkd`, and
counts only in the cgroup `/system.slice/systemd-networkd.service`; it runs as
its own user (`systemd-network`). A copy elsewhere, a session scope, a user unit of the same name and a
process with no readable cgroup do not count. The unit check follows the path,
also when `WAFIO_PROTECTED_EXE_PATHS` lists it again. It also works when the
agent runs in a cgroup namespace of its own, where `/proc/<pid>/cgroup` is
relative to that namespace: the agent then reads the unit's `cgroup.procs` under
PID 1's root (`/sys/fs/cgroup/system.slice/<unit>`) and counts a process the file
lists. A binary replaced on disk
(a package upgrade) counts until the next restart, but only while the running
file is one that only root can write, sits on the filesystem of the directory
its path names and has no name left; for a path that is not bound to a unit the
process must also be in the host mount namespace. While dpkg unpacks a package,
the old file keeps the name `<path>.dpkg-tmp` for a few seconds, and it counts
under that name too. A running file that something else keeps under another
name, such as a second hard link, does not count until that name is removed. On
a root filesystem that is an overlay, a replaced file of a lower layer keeps its
link count, so its process counts again only after a restart.
`systemd-executor` is the helper systemd 255 and later run between PID 1 and
each service.

Tencent Cloud's security agent is matched by the exact path
`/usr/local/qcloud/YunJing/YDEyes/YDService`, never by its name or the names of
its threads. It counts when it runs that file of the host in the mount namespace
of PID 1, as root (all four user IDs 0) and without a loader variable (see
below), and root alone can write the file and every directory on the way to it.
It reads `/etc/shadow` and the environment of every process as its job, and the
mark on its events (see below) lets the control plane tell those reads from
another program's. It is protected like the others: no Kill policy and no Kill
blocking stops the running process, also a policy that names it, and the
enforcement log then says the kill of a protected process was refused. With Kill
blocking on, a Kill policy for `execve` that names the program still refuses a
new start of it by a parent that is not protected, such as a shell script. A
copy at another path, the same file run by another user or in a mount namespace
of its own, and a program it execs do not count. It needs root also when you
list the path with a unit. A host without the file is not affected.

The checks of a process whose executable names a protected binary read its
files, which can wait on the process or on a file system. They do not hold up the
event reader: when they take longer than 50 ms, the event says the kill is
`requested` and the outcome follows in the enforcement log. While two checks of
one process, or 64 in all, are waiting, a further kill of theirs is not sent and
is logged as failed.

A program that the kernel is still loading, from a slow disk for example, has run
nothing and has no environment to read yet. Its kill waits until it is loaded,
however long that takes, and does not count among the 64. A daemon that starts
is loaded once, or twice behind `systemd-executor`: a process that a kill meets
in a fourth load, one program after the other, is not protected. A kill that the
checks held back is not sent when by then its policy was disabled, deleted or
kills no more, or its kill chain was disabled, deleted or changed, and the log
says so.

What a protected process did as root kills nobody, whatever it runs or whoever it
is by the time the event is read: `sshd-session` becomes the user who logs in and
then the user's shell. The same goes for a `setuid` or `setgid` of a process
that carries the mark, such as the ones with which OpenSSH checks after that
switch that root cannot come back. An `exec` is
the exception, since it is about the program that runs from then on. A policy on
`execve` that names `sshd-session` therefore ends what it starts, such as the
shell of root, but not `unix_chkpwd`, without which PAM refuses the login.

A protected process also gets `exe_verified` on its own trace events, so the
control plane can tell the WAF agent reading its TLS key, or the nginx master
loading its own, from another process reading it. The mark says only that the
kernel saw the process in the protected set. A child forked by a protected
process has it from its first instruction. It loses it when it gives up root
without an `exec` (the exit of `setuid`, `setreuid` or `setresuid`), unless its
program keeps the mark for any user (a path in `WAFIO_PROTECTED_EXE_PATHS`),
inside its unit, or through its own switch of user. `sshd`, `sshd-session` and
`sshd-auth` do the last: OpenSSH calls `setgid(0)`, `setuid(0)` and
`seteuid(0)` right after the switch to check that root cannot come back, and the
control plane downgrades those events only for a verified process. A session of
a user loses the mark when the kernel refuses the `seteuid(0)`; the process
before the login, which runs as the account `sshd`, keeps it. A child of PID 1
keeps the mark until its `exec`, because systemd switches to `User=` right
before it. A
kernel that rejects those three programs leaves the next refresh (5 s) to drop
the mark, as does a 32-bit call on x86_64. The refresh reads the user IDs of a
process again after it writes the entry and applies the same rule: a process
that read as root in the scan and gave up root before the write loses the entry
at once, because the kernel hook for `setuid` had no entry to drop.
A thread can rename itself with `prctl(PR_SET_NAME)`. A rule that trusts the
mark should therefore also match the process name and the user. The same set makes the WAF agent immune to Kill
policies, so a policy cannot take down the sites it fronts.

Across `exec` the kernel keeps the mark only when the new program is a file the
agent trusts. It tells files apart by device, inode number and inode generation,
never by name. The trusted files are the protected names (built-in and from
`WAFIO_PROTECTED_PROCESSES`) found in the system directories (`/usr/sbin`,
`/usr/bin`, `/usr/lib/openssh`, `/usr/lib/systemd` and the like), which keep the
mark only for root; the paths in `WAFIO_PROTECTED_EXE_PATHS`, which keep it for
any user; the Tencent Cloud path above, which keeps it only for root; the WAF
agent and systemd-networkd paths above, which keep it only inside their unit;
the programs of processes the agent has already verified,
while they still run the file it verified; and the `systemd-executor` file that
PID 1 holds open. The agent rewrites the
list every 5 s and again when a file with one of those names changes in one of
those directories. The first change applies at once and later changes within a
second wait up to a second, so a restart inside that second of the last rename
in a burst (an `openssh-server` upgrade renames `sshd`, `sshd-session` and
`sshd-auth`) loses the mark at `exec` until the next refresh. A program that only carries a protected name (a
copy, a renamed file, a binary in another directory) loses the mark at `exec`,
before its first instruction.

A file is trusted only if root owns it and neither its group nor others can
write it, and the same holds for the directory it is in and, for a configured
path, for every directory on the way to it. An account
that owns the file or one of those directories could rename a copy of its own
over a trusted path, or point a symlink at any program, and the agent would then
take that program for the daemon. The agent reads the paths inside the root of
PID 1, not its own, one name at a time. A symlink in a configured path, in a
directory or as the file itself (`/usr/local/bin/agentd` pointing to
`/opt/agentd/agentd`), is followed inside that root, but only out of a directory
that only root can write in, at most 40 links, and `..` never climbs above the
root. The file it leads to is in the list of files the `exec` trusts. A process
is matched by that file and by no other: the file it runs must be the one the
walk reaches now, and `/proc/<pid>/exe` shows the resolved path, not the
configured one (a symlink moved to another release leaves the process of the old
one unprotected until it restarts). A program that has the configured path only
in a mount namespace of its own, through a bind mount, is another file and does
not count. A configured
path that goes through a directory others can write has no match and no trusted
file, whatever the symlink in it points at: with `ln -sf /usr/bin/bash` in a
directory a service account owns, every shell of every user would otherwise
count as the daemon. The agent names that directory in its log and on the
self-check line as `untrusted_owner`, for a path that exists. The system
directories a protected name is searched in must not be symlinks, and a protected
name found there is never a symlink (on a host where `/bin` points to `usr/bin`
the file is found as `/usr/bin/<name>`). Without `openat2` (before Linux 5.6, or a
seccomp filter that refuses it) those directories still refuse every symlink; the
walk of a configured path needs only `openat`, `readlinkat` and `statx`. A
directory that is group-writable, as `/usr/local/bin` is on some Debian hosts
(`root:staff`, mode 2775), makes the files in it untrusted until it is set to
`755`, and is not watched. A configured path under `/usr/local` also needs
`/usr/local` itself at `755`; a protected name needs only its own directory at
`755`, which is watched whatever the directories above it allow. A directory that
does not exist when the agent starts is watched as soon as it appears (at the
next 5 s refresh), and one that is moved or replaced, or that a symlink in a
configured path now leads away from, is watched again the same way. When the last
part of a configured path is a symlink, the directory of the file it leads to is
watched as well, once a refresh has walked the path (a refresh that follows a
change in a watched directory walks it again first, so a symlink moved to another
release is followed at once). A WAF agent whose binary or directory an account
other than root owns (an installer that hands `/opt/wafio` to the service
account) is not protected and has no mark: leave both to root. The agent says so
once in its log for each such path ("can be written by an account other than
root"), at start with a warning too, and again if the path becomes writable
again.

The kernel checks the unit of the WAF agent and systemd-networkd at `exec` too.
It keeps the mark only when the new process runs in a cgroup of the default
hierarchy that is at level 2, is named like the unit and sits under
`system.slice`. The genuine binary run by root or by a user outside its unit
loses the mark at `exec`. A host with only cgroup v1 has no such cgroup, so its
processes lose the mark at `exec` too and get it back at the next refresh; a
hybrid host is untested. Only root can create a directory in `system.slice`.
The check reads the cgroup names with CO-RE and fails closed: a kernel without
the fields, a failed read or a name longer than 46 characters drops the mark.
The fields exist on Linux 5.10, 5.15, 6.1, 6.8 and 6.17, and the check ran on a
real kernel on 6.17 only. On 6.17 `kernfs_node.parent` is named `__parent`; the
program reads the parent through `cgroup.self.parent`, which every kernel has.
Newer kernels read `kernfs_node.name` under RCU; the field keeps its name, so
the same read applies.

Where the agent cannot identify a file, the mark is dropped at `exec` and comes
back at the next refresh once the process is verified. That covers a kernel
before 5.8 (no mount ID from `statx`), and a protected name in a nested
directory: list its path in `WAFIO_PROTECTED_EXE_PATHS`. A filesystem that
reports no inode generation (overlayfs, squashfs, erofs, and tmpfs on some kernels) is
trusted only when its superblock is mounted read-only (`ro` among the super
options in the mountinfo line, not the options of the mount), with generation 0,
which is what the kernel reads for a filesystem that never sets one. A
filesystem that sets one without exposing it has another value in the kernel, the
key does not match and the mark is dropped: the agent prefers not to trust. A
trace object without the image list, or a kernel where the `exec` hook did not
attach, also turns off the inheritance of the mark by children of protected
processes.

A protected process that forks gives its child a mark at once, from a budget the
agent refills at every refresh (room for 768 entries less those in the map). The
kernel takes one unit for each child and gives it back when it removes an entry,
at `exec` or at exit, up to the value of the refresh. A client that opens and
closes SSH connections as fast as `sshd` forks therefore does not use the budget
up and the logins that follow still get their mark. When the budget does run out,
the children are marked at the next refresh and the agent logs how many were
refused.
A kernel can leave out a run of the program at `fork` on a busy host. Such a
child gets the mark at its `exec` of a program that keeps it; a child that never
execs gets it at the next refresh.

A process started with `LD_PRELOAD`, `LD_AUDIT` or `LD_LIBRARY_PATH` set does
not count where the agent can read these variables. It looks for them in the
environment that the process holds at each refresh and before a kill, so a
process that got the mark at `fork` or `exec` is checked at the next refresh.
The environment of a process that runs as a service user is usually closed to
the agent. For such a user `<path>@<name>.service` rests on the unit's cgroup
and the file, and a plain path in `WAFIO_PROTECTED_EXE_PATHS` counts with these
variables set too.

Add daemons with `WAFIO_PROTECTED_PROCESSES` (basenames) and
`WAFIO_PROTECTED_EXE_PATHS` (absolute paths). An exe path written
`<path>@<name>.service` protects that binary only inside the cgroup
`/system.slice/<name>.service` and only while no process traces it, so a user
who starts the same binary by hand gets no protection from it. The unit name is
at most 46 bytes, and an instance of a template unit cannot be named. A plain
path protects the binary wherever and by whomever it runs, and the agent says so
once at start. `WAFIO_PROTECTED_REPLACE_DEFAULTS=true` drops every built-in
entry and protects only what these two variables name: `sshd`, `sshd-session`,
`sshd-auth`, `systemd`, `systemd-executor`, `systemd-journald`, `containerd`,
`dockerd`, `kubelet`, `nginx`, `unix_chkpwd`, the WAF agent, `systemd-networkd`
and Tencent Cloud's security agent. A Kill policy can then stop any of them that
you do not list again, the SSH server included. A shell or interpreter in the list is accepted with a warning, because
every process running it would become unkillable: any user for a path, root for
a name. A path whose own name is harmless counts too when it is a symlink to
one, such as busybox or `python3`; the warning and the self-check line show it
as `<path>-><file>`.

To keep every built-in entry but Tencent Cloud's security agent, set these three
lines and add your own names and paths to the two lists. The four paths keep
their unit requirement.

```sh
WAFIO_PROTECTED_REPLACE_DEFAULTS=true
WAFIO_PROTECTED_PROCESSES=sshd,sshd-session,sshd-auth,systemd,systemd-journald,containerd,dockerd,kubelet,systemd-executor,nginx,unix_chkpwd
WAFIO_PROTECTED_EXE_PATHS=/usr/local/bin/wafio-waf-agent,/opt/wafio/wafio-waf-agent,/usr/lib/systemd/systemd-networkd,/lib/systemd/systemd-networkd
```

Of the cloud providers' own security and monitoring agents only Tencent's
`YDService` is built in. To protect and mark another one, add the program it runs
to `WAFIO_PROTECTED_EXE_PATHS` and restart the host agent:
`readlink /proc/<pid>/exe` shows the path (for a script that is the interpreter,
which does not belong in the list), and `namei -l <path>` shows whether root
alone can write every step of it. The mark by itself lowers no severity: that
also takes a detection rule in the control plane that names the process and
`exe_verified`.

Check a running agent:

```sh
journalctl -u wafio-host-agent -b | grep 'protected-process self-check'
```

`kernel_set=present` means the kernel side protects them too. `proc_access=denied`
means the unit lacks `CAP_SYS_PTRACE`. `untrusted_owner=<paths>` lists files or
directories that an account other than root can write under a protected process,
or on the way to a configured path that exists, a directory that holds a symlink
among them: that process is not protected until root owns the path and neither
its group nor others can write it. A path that ends in `(deleted)` is a file replaced while the
process ran: find out how a file that an account other than root could write ran
there, fix its directory and restart the process. `unit_check=unavailable` means the agent is in a cgroup
namespace of its own and finds no readable `system.slice` under PID 1's root: the
WAF agent and systemd-networkd are then not protected, and a warning names them.

When more processes qualify than the kernel map holds (1,024), the processes
matched by name come first and the configured executables share the rest, the
oldest process of each first.

Read that line first. It names the kernel map (`map=trace_protected_tgids`), says
how many entries the agent wrote at start (`protected_tgids=`) against how many
processes matched (`matched_processes=`), and shows `kernel_missing=` when fewer
were written. To see the map as it is now, list the maps and dump one by its id.
`bpftool` cuts map names to 15 characters, so `trace_protected_tgids`,
`trace_protected_images` and `trace_protected_budget` all show as
`trace_protected`: `bpftool map dump name trace_protected_tgids` fails with
"can't parse name", and `name trace_protected` dumps all three, one after the
other.

```sh
sudo bpftool map list | grep -A1 'name trace_protected'
sudo bpftool map dump id <id>
```

The tgid map is the `hash` with `key 4B value 8B`: each key is a process ID and
each value the start time of that process in clock ticks (field 22 of
`/proc/<pid>/stat`). The image map is the `hash` with `key 16B` and the budget map
is the `array`.

### What the trace records

The trace object records system calls at their entry, by event type. A type also
covers the calls that do the same thing, and the event names the one that was used,
for example `setuid(0) requested [setresuid]`:

| Event | Also recorded for | Only when |
|---|---|---|
| `kill` | `tgkill`, `tkill`, `rt_sigqueueinfo`, `rt_tgsigqueueinfo`, `pidfd_send_signal` | the target is another process and the signal is not 0 |
| `rename` | `link`, `linkat`, `symlink`, `symlinkat` | always; the file is the old name, the arguments hold the new one |
| `chmod` | `fchmod` | the file gains a set-ID, execute or world-write bit |
| `chown` | `chown`, `lchown`, `fchown` | `fchown`: the owner changes |
| `setuid`, `setgid` | `setreuid`, `setresuid`, `setregid`, `setresgid` | the real ID changes, or a process that is not root and holds ID 0 nowhere takes it with its capability |
| `mprotect` | `mmap`, `pkey_mprotect` | `mmap`: the memory is writable and executable at once |
| `dup3` | `dup2` | a network connection becomes a standard stream of a process outside the protected set |
| `sendto` | `sendmsg`, `sendmmsg` and other sends | a UDP, raw or ping message names its destination; 32 a second for each process. While Kill blocking is on, also a message that BPF-LSM or another security module refuses |
| `connect` | a send with `MSG_FASTOPEN`; a connection of a 32-bit program or through io_uring; a TCP connection made for a mount (`mount.cifs`); the address that the kernel took, when a program changes the one of a `connect` while it starts | the address is an IPv4 or IPv6 one; also when BPF-LSM or another security module refuses the connection |
| `mount` | `move_mount` | always |
| `accept4` | `accept` | a policy with full coverage can match it |
| `openat` | an open of a 32-bit program, through io_uring, by a file handle or by the kernel for a program | a policy with full coverage can match it; also when a security module refuses the file or its creation; the event has only the path of the file, or none when that is not known |
| `unlink`, `rename` | an unlink, a rename or a link through io_uring, marked `[io_uring]` (a link says so itself) | a policy with full coverage can match it, or Kill blocking is on and refuses the type for some Kill policy; and the kernel is built with `CONFIG_SECURITY_PATH`, as those of the distributions are |
| `execve`, `execveat`, `unlink`, `rename` | the same calls of a 32-bit program, marked `[32-bit call]`, and its `link` and `symlink` | as for the last row |
| `chmod`, `chown`, `setuid`, `setgid` | the same calls of a 32-bit program, also the old ones with 16-bit IDs, marked with the name of the call or `[32-bit call]` | as for the last row; a policy only alerts |
| `socket`, `bind`, `listen` | the same calls through io_uring, marked `[io_uring]` | the kernel has them in io_uring (`socket` since 5.19, `bind` and `listen` since 6.11); a policy only alerts |
| `prctl` | the first 32-bit or x32 system call of a program | the kernel has a function for these calls to probe |

A container can have a user namespace of its own (LXC, rootless Podman, Docker with
`userns-remap`). Its root is an ordinary user of the host, so what the calls of the
second column do there to an owner, a mode or an ID has severity low. So has a new
owner or mode of a pseudo terminal (`/dev/pts/<number>`) anywhere: `sudo`, `sshd`
and `login` give a terminal to its user that way. `fchmod` keeps its severity in such
a container for a set-user-ID bit that a file of host root gains, or a set-group-ID
bit on a file of its group, as on an idmapped volume.

`setuid(0)`, `setgid(0)` and `fchownat` to root are reported with severity low there
too, when that ID 0 is not the host's root. Policies and kill chains judge these calls
with the severity they have on the host, and an event that one of them acts on keeps
it. A namespace with more than five ID ranges keeps the host's severities.

Kill chains and enforcement policies with standard coverage match the calls in the
first column. The events of the second column are recorded, go to the detection rules
and match policies with full coverage (see "Coverage of a policy"). BPF-LSM denial
works on the operation itself, whichever call asks for it (see "Kill with BPF-LSM").

The trace does not record:

- the calls of a 32-bit program that the table does not name, and the file calls of an
  x32 program;
- a call of a 32-bit program whose kernel function is missing or refuses a probe. The
  status names it, for example `32-bit chmod` or `__ia32_sys_chown16`;
- a message that a security module refuses while Kill blocking is off, except one of
  `sendto()`;
- a new file that one refuses to io_uring or to a 32-bit program, on a kernel that cannot
  attach BPF programs to the exit of its functions, which BPF-LSM needs as well;
- an open through io_uring or of a 32-bit program while no policy with full coverage can
  match an open. When Kill blocking refuses such an open for a policy with standard
  coverage, the program gets "Operation not permitted" and the dashboard shows nothing;
- an unlink, a rename or a link through io_uring while no policy needs those events (see the
  table). When Kill blocking refuses one because it is the last step of a kill chain, the
  program gets "Operation not permitted" and the dashboard shows nothing.

BPF-LSM denies the file operations among them all the same, and a `socket` of io_uring.
It has no program for `bind` and `listen`, so a Kill policy on those never denies. A host
whose programs need neither can turn io_uring off with `kernel.io_uring_disabled=2`
(kernel 6.6 and later) and 32-bit programs with the boot parameter `ia32_emulation=0`
(6.7 and later).

The agent attaches a probe that waits for a policy or for Kill blocking when the change
arrives, and the change waits up to a second for it. A kernel that takes longer, on a very
busy host, attaches it when it is ready. Until then its events are missing, for a call that
Kill blocking refuses too, and the status names the probe with "the kernel is still attaching
it". The kills of the other policies do not wait for that.

A path is the one the call names, made absolute with the directory of that moment:
the working directory or the directory descriptor. The kernel records that directory
with the event when its names are up to 63 bytes long and at most 16 levels deep (8
for a rename and for a program), else the agent asks `/proc` when it reads the event.
Symbolic links in a path stay as they are; an open can name the file behind them as well
(see "Coverage of a policy"). An exec, unlink, rename, chmod or chown is matched by the
path as the call names it; BPF-LSM checks the file itself. The process name is the one
the thread has at that moment, which a program can set. Work that io_uring does in a
thread of its own has the name of the program's main thread. The event says how sure its
values are:

- `[path read at exit]`: the page of the path was not in memory when the call
  started, so it was read when the call returned. An `exec` has the kernel's own copy
  and needs no mark.
- `[path unreadable]`, `[arguments unreadable]`, `[address unreadable]`: the value could
  not be read. `args_unreadable` is set.
- `[path of N bytes, the middle is missing]`: the event holds 255 bytes from each end
  of a path. Up to 510 bytes it is whole.
- `path_unresolved`: the directory of the path, or the file behind a descriptor, had
  no name any more when the agent looked.

The marks do not change what a policy with standard coverage matches.

While one of the two trace rings is 6/8 full, one user in one cgroup gets 1,024
events a second of what would otherwise always be kept, so one busy or hostile
process does not take the room of the others. Events of a kernel Kill are not
counted. The trace reports what it left out for this in the ring headroom alert, as
events of any severity, with severity high.

### The path of the program

A trace event sent to the control plane names the program of its process, as far as
the agent can tell:

- `exe_path` is the program as `/proc/<pid>/exe` names it. A file that was deleted or
  replaced ends in ` (deleted)`, as the kernel writes it. A path longer than 512 bytes
  begins with `[cut]` and keeps only its two ends.
- `exe_on_host` is there, and true, when three things hold: the program is the file at
  `exe_path` on the host; only root can change that file or a directory on the way to
  it; and the process is in the host's mount namespace. A program in `/tmp`, in a
  user's home or in a directory that an application owns or a group can write does not
  have it, because others can put another file there. A process in a mount namespace
  of its own does not have it either, because other libraries can be mounted over the
  real ones there: a container, and a service that systemd sandboxes (`PrivateTmp`,
  `ProtectSystem`). Owner and mode are what the file system reports, so a FUSE or
  network file system that reports root is believed.
- `exe_on_host` speaks of the file that was started, not of the libraries that its
  environment has it load.

The kernel records in each event which file the process ran, and a path is sent only
once the agent has found that file under it. A process that runs another program or
exits right after an event is still named when the agent knows the file of its `exec`,
found the same file on the host before, or showed another process of the same mount
namespace to run it under that name. A process that another one makes runs the same
program until it starts one. One of a container that is gone is named by the file of
its `exec` when its parent runs in the same container. For a script the program is its interpreter. The event of
an `exec` names the program that made the call; the new one is in `filename`.

A file with hard links has several names, as Perl does and, on some systems, all of
coreutils. A process gets the one it was started by, and none when that cannot be told,
as when the event of its start was lost.

Read them with these limits:

- `exe_path` is the path in the mount namespace of the process. In a container or a
  `chroot` it can be any path, `/usr/sbin/sshd` for a file that has nothing to do with
  the host's. Take it as a place on the host only with `exe_on_host`.
- A field is missing when the agent could not tell. A start, a connection or a write
  waits up to 20 ms for the check of a program seen for the first time, and not at all
  while many events wait to be sent.
- A program is checked again when an event of it comes 2 seconds or more after its
  last check, so an event can tell what was so up to 2 seconds before: after a delete,
  a rename or a new mode or owner of a directory.
- Policies and detection rules in the agent do not read the two fields, and the local
  API does not carry them. A control plane that does not know them ignores them.

### The unit, the asked path and the first of a kind

A trace event sent to the control plane also says which service it comes from, as far
as the agent can tell. A control plane that does not know these fields ignores them,
and the local API does not carry them.

- `unit` is the outermost `.service` or `.scope` of the cgroup of the process. A
  `session-<n>.scope` that is not where logind puts a login is sent with its folders.
  It is `container` for a process that has none of the host and runs in a container
  whose image the agent knows, as under Docker's `cgroupfs` driver: the control plane
  names such a service by its image. Otherwise it is missing: on a host without systemd,
  for a process below no unit of the host (only slices lie above one, so a unit of the
  systemd in an LXC container is none), when the process and its parent were gone before
  the agent read them, and for a container of the `cgroupfs` driver until the runtime has
  reported it. A container that the Docker or Podman API does not list has no image
  here, and neither has one on a host with cgroup v1 alone.
- `unit_fresh` is true when, less than a minute before the event, the agent first saw
  the cgroup, or systemd started the process or its parent as a command in it, as for a
  stop or a reload. The other processes of the service are not fresh then, and neither
  is what a program that such a command runs starts in turn. A process that PID 1
  adopted after its parent ended does not count, and neither does a command that
  `docker exec` runs in a container. Cgroups that exist when the
  agent starts are not new, except on a host that has been up for less than five
  minutes. A host with cgroup v1 alone never has it.
- `asked_path` is on `exec_exit` alone: the absolute path that the `exec` named. For a
  script or a link it is not the file that runs, which is `exe_path`.
- `cwd` is sent with an `execve` or `execveat` whose program path is relative, or whose
  interpreter is given a relative script. For the script the agent reads it from `/proc`,
  so it is missing when the program ended before that.
- `first_seen` marks an event of a kind the agent has not sent lately: a program that a
  unit started (`exec_exit`), a connection, or a write of a sensitive file. The
  forwarding filter lets it through. A login's events and events that the agent killed
  or blocked are not marked. A start or a connection of one kind is marked once in 24
  hours for a service, with at most 65 marks a day for its starts and as many for its
  connections. A write is marked once a minute, a refused one apart from one that was
  not, with at most 200 marks a minute for a service for each of the two. The host has
  600 marks a minute for connections and writes, and remembers 16,384 kinds in memory,
  so after a restart each one is marked again.

### Container names

The agent asks the Docker API, or Podman's, for the running containers and puts
their names on trace events. `WAFIO_CONTAINER_SOCKET` names another socket.

Where systemd holds Docker's socket (`docker.socket`), any connection to it
starts a stopped Docker. The first lookup after the agent starts connects
whatever runs, so a restart or an upgrade of the agent can start a Docker that
you stopped by hand. After that the agent connects only while a `dockerd`
accepts connections on the socket, so a Docker that you stop stays stopped. To
keep it stopped across a restart of the agent too, stop `docker.socket`. A
socket named in `WAFIO_CONTAINER_SOCKET` is connected to in every case. A Docker
socket that nothing listens on, as a dead Docker without `docker.socket` leaves
it, is given up for Podman's within a minute.

A container that stops keeps its name for 30 s more, so that its last events
still carry it.

### Trace events on their way to the control plane

Trace events the agent sends wait in a send queue of 32,768 events. When the
control plane takes events more slowly than the host produces them, a full queue
drops the oldest event of the most droppable class first: noise, then watched,
then significant. Within significant, HIGH and alerted events go after the
others, and kills and kill outcomes last. An event with `first_seen` that is none of
those last two goes after the significant events and before the HIGH and alerted
ones, also one whose program is still being checked or whose cgroup the agent does
not know yet to be a container's. The trace status counts the drops by class (`queue_dropped_*`).

A kernel with full preemption (`preempt=full`) can lose events in two ways:

- It runs no probe on a CPU where a thread, of any program, waits inside an update of a
  BPF map. This takes a host that updates BPF maps all the time.
- It skips the probe for raw messages, as `ping` sends them, on a CPU where another thread
  waits inside that probe. This takes a loaded `can_raw` module and a kernel without
  multi-kprobes: before Linux 5.18, or Debian 12.

The trace status counts the runs left out (`kernel_runs_skipped`): the first kind from
Linux 6.7 on, the second from 5.12 on.

The telemetry loop sends at most 4 batches of 500 events every 250 ms while a
burst keeps them full, about 8,000 events a second.

When the control plane has sent the stream its forwarding filter, the agent also
decides events before it queues them: it adds the container details, encodes the
event and asks the filter, with the same code ingest runs. Outside a pause (below),
an event the control plane would discard takes no queue slot and no place in a
batch. It stays in the recent and per-category events the local API reads, the
trace status counts it (`forward_filtered_suppressed`,
`forward_filtered_unstored`), and the next batch reports its rule hit. A report
carries at most 65,536 hits of one rule, as many as ingest keeps; the rest goes in
the next report. A stream that ends before it reports its hits hands them to the
next stream's first report.

The decision runs on the goroutine that reads the trace ring, so it runs only
while the queue holds a batch of 500 events or more. With a shorter queue the
telemetry loop keeps up, and the events wait undecided for the drain, which
decides them on its own goroutine. An event also waits for the drain when the
agent cannot yet say whether a container owns its cgroup: a new cgroup while
containers run, or any cgroup while the runtime is reachable and no container
runs. A container's first events are recorded before the runtime reports the
container, and the filter must see them with their container fields. The drain
adds the fields once the agent knows the container. A host without a container
runtime has nothing to wait for. An event the filter keeps but whose JSON is over
2 KiB waits for the drain too, which decides it again and sends it: the JSON of an
event grows with its arguments and paths, and the queue is bounded by events.
Outside a pause, an event the filter holds back is never queued, whatever its size.

The decision also stops while it holds back little. A long queue of events the
filter keeps outruns the drain (about 8,000 events a second), so the queue drops
most of them, and deciding each one on the reader only wastes its time. After 1,024
decisions that held back fewer than one event in four, the next 16,384 events queue
undecided and the agent then decides a window of 1,024 again. The pause and the
window in progress end when the queue falls below 500 events, because the drain
then keeps up. A filter that holds back a quarter or more is asked about every
event while the queue is long. A new filter on the same stream inherits the window
and any pause, so up to about 17,000 events of a long queue can queue undecided
before it is asked. Only a decision counts toward a window: an event the agent leaves to the drain
(no filter yet, a container not yet known) does not. An event queued in a pause
takes a queue slot and a place in a batch, and the drain decides it. If the queue
overflows first, the event counts as a queue drop (`queue_dropped_*`) and its rule
hit is lost; decided, it would count as `forward_filtered_*` and report its hit.
With a filter that keeps every event and 50,000 events a second against a
drain of 8,000 (`BenchmarkTraceReaderFlood`, "kept"), recording an event takes
2.4 µs with the decision on every event and 0.4 µs with the pause, which asks about
6 % of them.

What the decision costs the reader, measured on the office build host with one CPU
(`TestTraceRingBurstLoad`): the reader takes 3.3 µs an event without it and 4.8 µs
with it, and the decision allocates about 1.5 KB an event. At the unit's 40 % CPU
share the reader follows about 120,000 events a second without it and about 83,000
while it runs on every event. In the model, a burst of 8,000, 11,000 or 30,000
events a second loses and sheds nothing either way. At 100,000 events a second the
reader with the decision sheds 18 % of the events (the kernel sheds only events
below MEDIUM) and the reader without it sheds none. The test asks the hook for
every event, so its figures leave out the queue depth check, one atomic read, and
the pause.

An event queued while the stream holds no filter (the filter has not arrived, the
stream is down, the filter was refused or failed) is decided when the telemetry
loop drains it. A host agent that sends over HTTP sends every event.

Memory: the queue is bounded by events, not bytes. A queued event takes a
536-byte slot plus its strings. An event decided before the queue keeps its JSON
in place of its strings, up to 2 KiB: 525 bytes for a plain file event, 717 with
container fields. An event whose JSON is longer waits undecided for the drain.
A full queue of decided events holds at most 32,768 x (536 B + 2 KiB), about
80 MiB; plain file events take about 17 MiB of slots and 16 to 22 MiB of JSON.
An event queued undecided keeps its strings, and a file event with a long working
directory path takes about 9 KiB, so a full queue of them holds about 290 MiB. The
slot buffers grow only while a burst outruns the telemetry loop and are released
once a class drains empty.

The enforcement log is bounded too: when it is full it gives up its oldest
least severe entry, so kills stay longest, then HIGH and CRITICAL events. A
kill that fails again for the same policy or chain, process and kind of event
within a minute goes before all of these; until then it is kept and sent like
any other. The journal gets each line about one policy and process at most once
a minute, with the number left out before it. The local API also shows the
entries already sent to the control plane, until new ones need their room. Its
event stream sends a new client the log once, then each new or changed entry.
Clearing the log through the API empties what it shows. Entries not yet sent
are still sent, unless the log fills up: it gives up cleared entries first.

### Memory use and map sizes

The firewall keeps its state in BPF maps that the kernel preallocates when the
agent loads them, whatever the traffic. Every host used to pay about 190 MB of
kernel memory for them. The agent now sizes the maps from the memory of the host
when it loads them, so a small server does not pay for the capacity of a large one.

**Formula.** The memory basis R is `MemTotal` from `/proc/meminfo`, lowered to
the smallest numeric `memory.max` on the agent's cgroup v2 path up to the root
(kernels from 5.11 charge map memory to the cgroup; cgroup v1 is ignored). If
`MemTotal` cannot be read the agent uses the full sizes and logs a WARN. The
scale is `s = min(1, R / 8 GiB)`. Each hash or LRU map gets
`clamp(trunc(ceiling * s), floor, ceiling)`: the ceiling is the size the object
declares, the floor is what a small server still needs. An LRU map keeps at least
1024 entries for each possible CPU (at most its ceiling), because every CPU holds
free nodes back and eviction starts before the map is full; `wafio_conntrack_in` keeps
256, so it stays at most a quarter of `wafio_conntrack`. `trace_events` is the
largest power of two at most 16 MiB * s, between 4 and 16 MiB. No size is ever
above its ceiling, and the same formula applies to every map.

| Map | Type | Ceiling | Floor |
|---|---|---|---|
| `wafio_conntrack` | LRU | 500000 | 65536 |
| `wafio_conntrack_in` | LRU | 100000 | 16384 |
| `wafio_syn_state` | hash | 200000 | 16384 |
| `wafio_rate_state` | hash | 100000 | 16384 |
| `wafio_portscan` | hash | 100000 | 16384 |
| `wafio_bandwidth` | LRU | 100000 | 8192 |
| `wafio_geoip` | LRU | 100000 | 16384 |
| `wafio_jail` | hash | 65536 | 16384 |
| `trace_open_pending` | hash | 2048 | 512 |
| `trace_events` | ring buffer | 16 MiB | 4 MiB |

`wafio_egress_blocklist` is not scaled: it is allocated on insert, so its memory
follows its content, and its capacity stays 100000. The maps of 1 MB or less keep
their fixed sizes. The memory the sized maps preallocate (key, value and about 64
bytes an entry, estimated):

| Host memory | 1 GB | 2 GB | 4 GB | 8 GB and more |
|---|---|---|---|---|
| Sized maps | 30 MB | 49 MB | 98 MB | 195 MB |

At the smallest scale the sized maps take about 29 MB, at full scale about 195 MB.
The LPM tries (allow, block, geo CIDR, egress subnets) are allocated on insert and
grow with their content.

**Setting.** `--ebpf-map-scale` takes `auto` (the default) or a number above 0 and
at most 1, which replaces `s`: `1` gives every host the full sizes, `0.001` every
map its floor. `WAFIO_EBPF_MAP_SCALE` is read when the flag is not set, so the
unit's `ExecStart` stays as it is. Any other value stops the start with
`invalid --ebpf-map-scale "1.5" (or WAFIO_EBPF_MAP_SCALE): want auto or a number above 0 and at most 1`.
Every start logs the sizes in use, for example:

```
eBPF map sizing: scale=0.240 source=auto memory=1962MiB (meminfo) wafio_conntrack=119750 wafio_conntrack_in=23950 wafio_syn_state=47900 wafio_rate_state=23950 wafio_portscan=23950 wafio_bandwidth=23950 wafio_geoip=23950 wafio_jail=16384 trace_open_pending=512 trace_events=4MiB est=44MiB
```

**When a map is full.** A full map drops legitimate traffic only in the cases named
here, and no protection goes off without a signal.

| Map | When full |
|---|---|
| `wafio_conntrack` (LRU) | Evicts the flows used least recently. TCP connections and the flows the host opened share its entries. When they need more than it has, quiet flows lose theirs. A host-opened UDP flow without its entry gets no answer under an ingress default deny until the host sends again. A host-opened TCP flow that lost its entry passes again by socket proof: an ACK (no SYN, no RST) that a check replies skip would drop (the family-wide block, geo allow mode, the ingress default deny, the rate limit) passes as a reply when the kernel holds an established connection for exactly its 4-tuple and no listener owns the local port. A forged ACK finds no such socket. The proof runs only at such a drop, so a packet that passes anyway costs no socket lookup. A TCP segment that opens no connection gets an entry only when the kernel holds its connection, so segments of no connection evict nothing. The host alone ends a connection it accepted (its FIN or RST) and starts the next one on the same ports (its SYN-ACK). A flow the host opened ends with the host's RST or after five quiet minutes. |
| `wafio_conntrack_in` (LRU) | Evicts the entries used least recently. It holds the inbound packets that need no handshake: UDP, protocols without ports and frames whose ports XDP cannot read. These entries take no room in `wafio_conntrack`. An answer the host sends after the entry is gone counts there as a flow the host opened. Under an egress default deny, a UDP client whose entry was evicted gets no answer until its next packet. |
| `wafio_syn_state`, `wafio_rate_state`, `wafio_portscan` (hash) | The insert is refused. The packet passes and the per-source check is skipped, with no event. A source already tracked stays tracked, so a known abuser stays limited. The refusals count in `state_table_full` and in `wafio_state_full`. A source over the port scan limit keeps its connections and the ports it reached within the limit; its new connections to other ports drop until the window ends. A SYN proves no address, so a scan under a forged address does this to the address it names. |
| `wafio_bandwidth` (LRU) | Evicts. The accounting is incomplete; no verdict depends on it. |
| `wafio_geoip` (LRU) | Evicts. An evicted address escapes the reactive geo block until the enricher resolves it again. The enricher clears its own cache when it reaches the size of the map. The geo CIDR tries are not affected. |
| `wafio_jail` (hash) | Refuses a new address. The agent first deletes the entries past their TTL and tries once more (at most one such sweep a second, since a sweep reads every entry). A new entry then takes the place of the entries the jail token pushed longest ago (a 64th of the map at a time, without the one second limit). If there is still no room the local API answers `409 IP_LIST_FULL` and the refusal is counted. An entry made with the full token is never evicted, and the WAF agent still blocks at L7. |
| `trace_open_pending` (hash) | The open result is unknown. The event leaves without a result and counts in `open_result_unknown`. An open whose path could not be read at entry (its page is not mapped yet) then leaves with an empty path as well, marked `[path unreadable]` in its description. Such an open is INFO, and the control plane stores a file event only from MEDIUM up or when a policy acted on it, so it is normally not stored: the only sign of a full map is a rising `open_result_unknown`. |
| `trace_events` (ring) | Low-severity events are shed at 6/8 full and the losses are counted. |

**What the operator sees.** The status carries `map_sizing` (`ebpf_status` for the
firewall maps, `trace_status` for the trace maps): the scale and where it came
from, the memory it came from, and for each sized map `max_entries`, the size the
object declares, the live `entries` (sampled every 30 s), `full_count` (inserts
refused since start; absent for the LRU maps) and `last_full_at`. The two conntrack
tables keep the entries of ended flows until they need their room, so on a busy
host they always sit at capacity: their `entries` counts only the flows still fresh
(30 s for UDP, 300 s for TCP since their last packet), and `last_full_at` is the
last sample that found those within one eviction margin of full, when a table
evicts live flows. `wafio_bandwidth` and `wafio_geoip` are caches that fill up and
evict by design; they report `entries` and never count as full. While a
firewall map was full in the last 10 minutes the status adds one coverage warning,
`eBPF maps full in the last 10 minutes: <names>. Map scale <s> (<source>): raise WAFIO_EBPF_MAP_SCALE (at most 1) or look for a flood.`,
which marks the host degraded in the fleet view. The agent logs a WARN when a map
becomes full, at most once every 10 minutes for each map. A full map during a flood
is the table doing its job: raise the scale only when it is full without one.

**Restart and upgrade.** Every start creates its maps at the size it computes, so a
change of size or of the agent version cannot meet an old map. One map outlives the
agent: the conntrack table, pinned as `wafio_conntrack` in `--pin-path`
(`/sys/fs/bpf/wafio`, for root only). The next start reads there which connections
the firewall accepted, also after a crash, and then puts its own table in that place.
The table keeps its memory while the agent is stopped, about 10 MB at the smallest
scale and 76 MB at full scale; after an uninstall, remove the directory or reboot.
Every restart begins with an empty conntrack table and loses the detection counters,
the jail, the bandwidth accounting and the geoip cache, whatever the size; the policy
comes back from the last good state. Inbound flows to allowed ports pass and TC
adopts them again. Host-opened TCP passes by socket proof, and what the earlier table
has as opened by the host stays so: its next packet meets the egress policy.
Host-opened UDP recovers on the host's next outbound packet.

A TCP connection the host forwards, of a container or a guest, has no socket here:
with the policy back, and before it connects to the control plane, the start copies
those that cross the interface from the kernel's own table (netfilter conntrack,
which address translation uses). The interface may be a member of a bond or a bridge,
or carry VLANs. The start copies only connections that both sides use and that the
policy would let open now (IP lists, jail, geo, port policy). A forwarded connection
that the policy refuses ends, also one opened before the policy was back. One that a
client opened must also have been accepted by the firewall, before the restart or
after the attach, and keeps the time of its last packet: one that had ended stays
ended. When a client opened it while no agent ran, it goes on under egress
allow; under egress Deny All the client has to connect again. The first start after
an upgrade from a version that did not keep the table (2.3.0 and older) treats all of
them this way. The log says how many connections were taken over, how many were
refused and how many the firewall did not see open. 240000 connections take about 7
seconds, or twice that with half a CPU; after 30 seconds the start goes on without
the rest. Every packet still meets the port policy. Jail entries return when the WAF
agent jails the address again. Geo allow mode starts its grace again; a forwarded
connection must come from an allowed country.

The last good restore cannot fail on size, because the egress capacity does not
depend on the scale. TC takes size and flags of every shared map from the XDP map, so
a size difference between two objects cannot switch the firewall off. On a kernel
that attaches TC through a legacy clsact filter (before 6.6), a start removes the
`wafio_` filters that a killed agent left behind. Between the old programs detaching
and the new ones attaching the host runs unfiltered; `docs/lab.md` has the measured
time.

**Known limits.** Under egress Deny All, a DNAT or container flow whose entry was
evicted is cut until the client reconnects: the socket proof sees only sockets of
the host namespace, and a fix needs the netfilter conntrack kfuncs (kernel 6.0 and
later). After a restart the same holds for connections that are not in the netfilter
table, such as those of a virtual machine on a bridge without `br_netfilter`. Host-opened
UDP has no proof and recovers only on the host's next outbound packet. An agent with
old objects ignores the setting, and a new agent with old objects sizes the maps by
name but keeps an LRU jail (no full signal) and has no socket proof; the bundle ships
the objects with the binary, so this happens only on a mixed manual install.

### What a default deny drops

A default deny (Deny All) of a direction drops every TCP and UDP packet that no
rule allows and that is no reply. TCP and UDP port 0 is no service: no rule can
allow it, and a default deny drops it. The control plane, DHCP and IPv6 neighbour
and router discovery from the link (hop limit 255) always pass, to a global address
too. So does the reset the host sends for a connection it does not know, for example
after a reboot, and the peer's reset of a connection the host opened. A connection
the host opens from a service port meets the egress policy like any other.

`control_plane_egress` in the policy says who opens connections to the control plane's
address and port past the egress policy. `any_process`, or a policy without it, means
every process. With `agents_only` these are root and the user of the running service
`wafio-waf-agent.service`; every other process needs a rule, as for any other address.
The agent reads that user from the cgroup of the service every minute. While it cannot,
the last one counts, at first the system user `wafio`, and the log says so once. Only
the first packet of a connection is checked, so open ones stay. A routed container's
packets carry no process and pass. One on the bridge of the protected interface, or
with a macvlan of it, counts by its numeric user inside the container, so root passes
there, in an unprivileged container too. The agent announces the firewall feature
`control_plane_egress` when the loaded TC object has `wafio_agent_uids`.

Protocols without ports have a mode of their own for each direction: the policy names
it in `other_protocols_ingress` and `other_protocols_egress`, and the objects read it
from `other_proto` in `struct port_policy_config`. A policy without it means allow.
The agent refuses an unknown name, and announces the firewall feature
`other_protocols` when both loaded objects apply the mode.

| Mode | Passes |
|---|---|
| allow (0) | Every protocol other than TCP and UDP. |
| essential (1) | ICMP and ICMPv6 errors, a ping to this host and its answer, multicast listener and router discovery, and the answers to an SCTP, GRE, ESP or other flow that a protocol rule allowed. The list follows RFC 4890 section 4.4.1 and the ufw defaults. |
| deny (2) | Only what the host would lose its network without: ICMP fragmentation needed, ICMPv6 packet too big, multicast listener reports, and neighbour and router discovery. |

A port rule with port 0 and a protocol number allows that protocol in every mode:
GRE is `{"port": 0, "proto": "gre"}`, or `"47"`. Such a rule can only allow. The
tunnels (IPIP 4, GRE 47, ESP 50, AH 51), SCTP 132, VRRP 112, IGMP 2 and a ping that
this host starts (ICMP 1, ICMPv6 58, egress) need one under essential and deny. A
dropped packet gives an event with the protocol, the ICMP type (`icmp_type`, byte
`tcp_flags` of the kernel event) and the reason `port_policy`; in monitor mode it
passes and the event says `would_drop`.

An XDP buffer can end before the ports of a packet with long IPv6 extension
headers. TC ingress then applies the port policy.

### eBPF objects ship with the binary

The release bundle carries the compiled objects next to the binary
(`ebpf/wafio_{xdp,tc,trace}.o`). Install them together: a binary and objects
from different builds can disagree on map layouts. Nothing pushes an object to a
host at run time. The first start after an upgrade needs the new objects in
`/etc/wafio/ebpf/`.

## Release

```sh
scripts/build-dist.sh v2.0.0
```

It builds the objects, builds the binary with `go build -trimpath` and writes
`dist/host-agent/`: the binary, `ebpf/` with the objects, their C source in `ebpf/src/`
and the GPL-2.0 text as `ebpf/COPYING`, `systemd/` with the unit, `NOTICES.txt`, `VERSION`
and `SHA256SUMS`. It signs and uploads nothing. The binary is not obfuscated.

`scripts/release.sh` of wafio-release takes the directory with `--host-agent`, adds
`install.sh`, packs `wafio-host-agent-<version>-linux-amd64.tar.gz`, signs it, writes an
SBOM and uploads it. The bundle layout is `deploy/BUNDLE.md` there. The version reaches
the control plane in the agent's Hello message through
`-X github.com/wafio/wafio-agent-host/internal/agent.AgentVersion`.

`NOTICES.txt` is generated: `scripts/gen-notices.sh`.

## Layout

```
cmd/wafio-host-agent/     entry point and the fetch-data command
internal/agent/           connection to the control plane, telemetry, bundle apply, firewall and trace sync
internal/ebpf/            loader, firewall manager, trace manager, policy engine
internal/ebpf/bpf/        BPF C sources and vmlinux.h (GPL-2.0; shipped as ebpf/src/ in the bundle)
licenses/                 GPL-2.0 text, shipped as ebpf/COPYING in the bundle
internal/ebpf/integration/  Linux integration fixtures and VM scenarios
deploy/systemd/           unit and env example, shipped inside the bundle
docs/lab.md               Linux lab and test levels
scripts/                  ci-local.sh, build-ebpf.sh, build-dist.sh, gen-notices.sh
.github/workflows/        ci.yml (pushes to main and pull requests), ebpf-vm.yml (manual)
```

## License

Copyright (C) 2026 Wafio. This program is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License, version 3 only, as published by the Free Software Foundation. It comes without any warranty. The full text is in `LICENSE` (SPDX: `GPL-3.0-only`).

The BPF programs under `internal/ebpf/bpf/` are the exception: they carry the SPDX identifier GPL-2.0 in their file headers. The Linux kernel lets a BPF program call GPL-only helpers only when the program declares a licence the kernel accepts, so those files stay under GPL-2.0. The text of GPL-2.0 is `licenses/GPL-2.0.txt`; every bundle ships it as `ebpf/COPYING`, with the C source of the objects in `ebpf/src/`. Third-party notices are in `NOTICES.txt`.

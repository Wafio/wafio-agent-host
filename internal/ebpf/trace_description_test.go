package ebpf

import "testing"

func TestBuildDescription(t *testing.T) {
	tests := []struct {
		name string
		ev   TraceEvent
		want string
	}{
		{"execve with args", TraceEvent{EventType: TraceExecve, Filename: "/bin/ls", Args: "-l /tmp"}, "Executed: /bin/ls -l /tmp"},
		{"execve without args", TraceEvent{EventType: TraceExecve, Filename: "/bin/ls"}, "Executed: /bin/ls"},
		{"execveat with args", TraceEvent{EventType: TraceExecveat, Filename: "/bin/sh", Args: "-c id"}, "Executed: /bin/sh -c id"},
		{"execveat without args", TraceEvent{EventType: TraceExecveat, Filename: "/bin/sh"}, "Executed: /bin/sh"},

		{"open read", TraceEvent{EventType: TraceOpen, Filename: "/etc/passwd"}, "Opened /etc/passwd (read)"},
		{"open write", TraceEvent{EventType: TraceOpen, Filename: "/tmp/a", Flags: 0x241}, "Opened /tmp/a (write)"},
		{"open read/write", TraceEvent{EventType: TraceOpen, Filename: "/tmp/a", Flags: 2}, "Opened /tmp/a (read/write)"},
		{"open access mode 3", TraceEvent{EventType: TraceOpen, Filename: "/tmp/a", Flags: 3}, "Opened /tmp/a (read)"},
		{"open failed with errno", TraceEvent{EventType: TraceOpen, Filename: "/nope", ActivityOutcome: "failure", RetVal: -2}, "Open of /nope failed: no such file or directory (read)"},
		{"open failed write", TraceEvent{EventType: TraceOpen, Filename: "/root/x", Flags: 1, ActivityOutcome: "failure", RetVal: -13}, "Open of /root/x failed: permission denied (write)"},
		{"open failed without result", TraceEvent{EventType: TraceOpen, Filename: "/x", ActivityOutcome: "failure"}, "Open of /x failed: result 0 (read)"},
		{"open success outcome", TraceEvent{EventType: TraceOpen, Filename: "/x", ActivityOutcome: "success"}, "Opened /x (read)"},

		{"connect tcp", TraceEvent{EventType: TraceConnect, Addr: "10.0.0.1", Port: 443}, "TCP connect to 10.0.0.1:443"},
		{"connect dns", TraceEvent{EventType: TraceConnect, Addr: "10.0.0.2", Port: 53}, "DNS connect to 10.0.0.2:53"},
		{"connect without address", TraceEvent{EventType: TraceConnect, Port: 80}, "Outbound connection"},
		{"connect without port", TraceEvent{EventType: TraceConnect, Addr: "10.0.0.1"}, "Outbound connection"},

		{"accept", TraceEvent{EventType: TraceAccept, Detail: 7}, "Accepted connection on fd 7"},
		{"clone", TraceEvent{EventType: TraceClone, Detail: 1234}, "Forked child PID 1234"},
		{"exit", TraceEvent{EventType: TraceExit, RetVal: -1}, "Process exited (code=-1)"},
		{"kill", TraceEvent{EventType: TraceKill, Detail: 9, Flags: 42}, "Sent signal 9 to PID 42"},
		{"unlink", TraceEvent{EventType: TraceUnlink, Filename: "/tmp/x"}, "Deleted: /tmp/x"},
		{"rename", TraceEvent{EventType: TraceRename, Filename: "/a", Args: "/b"}, "Renamed: /a → /b"},
		{"chmod", TraceEvent{EventType: TraceChmod, Filename: "/f", Flags: 0o755}, "Changed permissions of /f to 0755"},
		{"chmod setuid", TraceEvent{EventType: TraceChmod, Filename: "/f", Flags: 0o4755}, "Changed permissions of /f to 4755"},
		{"chown", TraceEvent{EventType: TraceChown, Filename: "/f", Detail: 33}, "Changed owner of /f to uid=33"},
		{"setuid", TraceEvent{EventType: TraceSetuid, Detail: 0}, "setuid(0) requested"},
		{"setgid", TraceEvent{EventType: TraceSetgid, Detail: 5}, "setgid(5) requested"},

		{"ptrace traceme", TraceEvent{EventType: TracePtrace, Detail: 0, Flags: 77}, "ptrace(PTRACE_TRACEME) on PID 77"},
		{"ptrace poketext", TraceEvent{EventType: TracePtrace, Detail: 4, Flags: 77}, "ptrace(PTRACE_POKETEXT) on PID 77"},
		{"ptrace pokedata", TraceEvent{EventType: TracePtrace, Detail: 5, Flags: 77}, "ptrace(PTRACE_POKEDATA) on PID 77"},
		{"ptrace attach", TraceEvent{EventType: TracePtrace, Detail: 16, Flags: 77}, "ptrace(PTRACE_ATTACH) on PID 77"},
		{"ptrace seize", TraceEvent{EventType: TracePtrace, Detail: 0x4206, Flags: 77}, "ptrace(PTRACE_SEIZE) on PID 77"},
		{"ptrace other request", TraceEvent{EventType: TracePtrace, Detail: 99, Flags: 77}, "ptrace(request=99) on PID 77"},

		{"mount", TraceEvent{EventType: TraceMount, Filename: "/dev/sda1", Args: "/mnt"}, "Mounted /dev/sda1 on /mnt"},
		{"umount", TraceEvent{EventType: TraceUmount, Filename: "/mnt"}, "Unmounted /mnt"},
		{"module load", TraceEvent{EventType: TraceModuleLoad, Detail: 3, Args: "a=b"}, "Kernel module loaded (fd=3, params=a=b)"},
		{"init module", TraceEvent{EventType: TraceInitModule, Detail: 4}, "Kernel module loaded (fd=4, params=)"},

		{"mprotect none", TraceEvent{EventType: TraceMprotect}, "mprotect() — memory made executable"},
		{"mprotect write", TraceEvent{EventType: TraceMprotect, Flags: 2}, "mprotect(W) — memory made executable"},
		{"mprotect exec", TraceEvent{EventType: TraceMprotect, Flags: 4}, "mprotect(X) — memory made executable"},
		{"mprotect rwx", TraceEvent{EventType: TraceMprotect, Flags: 7}, "mprotect(RWX) — W^X violation (JIT runtimes do this; shellcode indicator otherwise)"},

		{"bind address", TraceEvent{EventType: TraceBind, Addr: "0.0.0.0", Port: 80}, "Bound to 0.0.0.0:80"},
		{"bind port only", TraceEvent{EventType: TraceBind, Port: 80}, "Bound port 80"},
		{"bind address without port", TraceEvent{EventType: TraceBind, Addr: "0.0.0.0"}, "Bound port 0"},

		{"socket unix stream", TraceEvent{EventType: TraceSocket, AddrFamily: 1, Detail: 1}, "Socket creation requested (AF_UNIX, SOCK_STREAM)"},
		{"socket inet dgram", TraceEvent{EventType: TraceSocket, AddrFamily: 2, Detail: 2}, "Socket creation requested (AF_INET, SOCK_DGRAM)"},
		{"socket inet6 raw", TraceEvent{EventType: TraceSocket, AddrFamily: 10, Detail: 3}, "Socket creation requested (AF_INET6, SOCK_RAW)"},
		{"socket netlink masked type", TraceEvent{EventType: TraceSocket, AddrFamily: 16, Detail: 0x80801}, "Socket creation requested (AF_NETLINK, SOCK_STREAM)"},
		{"socket rxrpc", TraceEvent{EventType: TraceSocket, AddrFamily: 33, Detail: 2}, "Socket creation requested (AF_RXRPC, SOCK_DGRAM)"},
		{"socket unknown family and type", TraceEvent{EventType: TraceSocket, AddrFamily: 5, Detail: 5}, "Socket creation requested (domain=5, type=5)"},
		{"socket raw esp", TraceEvent{EventType: TraceSocket, AddrFamily: 2, Detail: 3, Flags: 50}, "Socket creation requested (AF_INET, SOCK_RAW, IPPROTO_ESP=50)"},
		{"socket raw other protocol", TraceEvent{EventType: TraceSocket, AddrFamily: 2, Detail: 3, Flags: 6}, "Socket creation requested (AF_INET, SOCK_RAW)"},
		{"socket stream protocol 50", TraceEvent{EventType: TraceSocket, AddrFamily: 2, Detail: 1, Flags: 50}, "Socket creation requested (AF_INET, SOCK_STREAM)"},

		{"listen", TraceEvent{EventType: TraceListen, Detail: 3, Flags: 128}, "Listening on fd 3 (backlog=128)"},
		{"dup to stdin", TraceEvent{EventType: TraceDup, Detail: 5, Flags: 0}, "Duplicated fd 5 → stdin"},
		{"dup to stdout", TraceEvent{EventType: TraceDup, Detail: 5, Flags: 1}, "Duplicated fd 5 → stdout"},
		{"dup to stderr", TraceEvent{EventType: TraceDup, Detail: 5, Flags: 2}, "Duplicated fd 5 → stderr"},
		{"dup to other fd", TraceEvent{EventType: TraceDup, Detail: 5, Flags: 7}, "Duplicated fd 5 → fd 7"},
		{"pipe", TraceEvent{EventType: TracePipe}, "Pipe created"},

		{"prctl dumpable", TraceEvent{EventType: TracePrctl, Detail: 4}, "prctl(PR_SET_DUMPABLE)"},
		{"prctl name", TraceEvent{EventType: TracePrctl, Detail: 15}, "prctl(PR_SET_NAME)"},
		{"prctl seccomp", TraceEvent{EventType: TracePrctl, Detail: 22}, "prctl(PR_SET_SECCOMP)"},
		{"prctl capbset", TraceEvent{EventType: TracePrctl, Detail: 24}, "prctl(PR_CAPBSET_DROP)"},
		{"prctl no new privs", TraceEvent{EventType: TracePrctl, Detail: 38}, "prctl(PR_SET_NO_NEW_PRIVS)"},
		{"prctl ambient", TraceEvent{EventType: TracePrctl, Detail: 47}, "prctl(PR_CAP_AMBIENT)"},
		{"prctl other option", TraceEvent{EventType: TracePrctl, Detail: 1}, "prctl(option=1)"},

		{"memfd", TraceEvent{EventType: TraceMemfd, Filename: "jit"}, "memfd_create(jit) requested"},

		{"type without a case uses the table", TraceEvent{EventType: TraceSendto}, TraceEventTypes[TraceSendto].Description},
		{"unknown type", TraceEvent{EventType: 0xffff}, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := buildDescription(tc.ev); got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
	if TraceEventTypes[TraceSendto].Description == "" {
		t.Error("the sendto fallback case needs a table description to prove anything")
	}
}

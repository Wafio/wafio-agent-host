package ebpf

import "strings"

// traceProbe maps a program of wafio_trace.o to its tracepoint. Portable (no
// build tag) so TestTraceProbesMatchObjectSource can check it against the C
// source on any host.
type traceProbe struct {
	funcName string // C function name = key in Collection.Programs
	group    string // tracepoint group (e.g. "syscalls" or "sched")
	name     string // tracepoint name (e.g. "sys_enter_execve")
	raw      bool   // use stable raw tracepoint args instead of formatted event record
	kprobe   bool   // name is a kernel function, the program a kprobe on it
	// instead: the programs for a kernel that has the function name but refuses a probe
	// on it, the first that attaches: a multi-kprobe on the same function or on
	// ia32Syscalls, or an fentry program on the same function.
	instead []string
	// onDemand: attached while this finds that the policies or Kill blocking need its
	// events (demandProbe), not at start.
	onDemand func(killRoutes) bool
	as       string // name in the status, when another program has the same tracepoint
	// optional: added after the objects were last verifier-checked on a real
	// kernel (legacy file syscalls). A kernel that rejects it drops only this
	// program (createDroppingOptional), not the whole trace object.
	optional bool
	// mayBeAbsent: the syscall is missing on some architectures or kernels
	// (open/creat/unlink/rename/chmod on arm64, renameat on riscv,
	// fchmodat2 before 6.6), or the kernel function in some builds; a missing one is
	// not a probe failure.
	mayBeAbsent bool
	// maintenance: the program emits no event and only keeps the protected set
	// current, and an object of an earlier release may lack it. A program that is
	// missing from the object is not a capture gap.
	maintenance bool
	// kprobeTwin: a syscall with a user-string argument (path, name, module
	// parameters). The object also has trace_ksys_<syscall>, the same hook
	// as a kprobe on the syscall's arch wrapper, used where the kernel's
	// syscall tracepoint copies those strings from user memory before the
	// program runs (Linux 6.19+/7.0: perf_syscall_enter -> sys_fault_user,
	// whose retry loop WARNs once a CPU passed 2^32 context switches).
	kprobeTwin bool
}

var traceProbes = []traceProbe{
	// First, the result of an open: the exit side of the four open syscalls. Each
	// adds ret_val to the open event the entry probe recorded. With all of them
	// attached the kernel holds opens for it (holdOpens), so no open of the start
	// leaves without its result. All four are optional: a kernel that rejects one
	// keeps the trace object, and open events then carry no result.
	{funcName: "trace_sys_exit_openat", group: "syscalls", name: "sys_exit_openat", optional: true},
	{funcName: "trace_sys_exit_openat2", group: "syscalls", name: "sys_exit_openat2", optional: true},
	{funcName: "trace_sys_exit_open", group: "syscalls", name: "sys_exit_open", optional: true, mayBeAbsent: true},
	{funcName: "trace_sys_exit_creat", group: "syscalls", name: "sys_exit_creat", optional: true, mayBeAbsent: true},

	// Process
	{funcName: "trace_sys_exit_execve", group: "syscalls", name: "sys_exit_execve"},
	{funcName: "trace_sys_exit_connect", group: "syscalls", name: "sys_exit_connect"},
	{funcName: "trace_sys_enter_sendto", group: "syscalls", name: "sys_enter_sendto"},
	{funcName: "trace_sys_enter_bpf", group: "syscalls", name: "sys_enter_bpf"},
	{funcName: "trace_sys_enter_execve", group: "syscalls", name: "sys_enter_execve", kprobeTwin: true},
	{funcName: "trace_sys_enter_execveat", group: "syscalls", name: "sys_enter_execveat", kprobeTwin: true},
	// Protected-set maintenance: exec (emits no event), exit and the exit of the
	// UID calls attach before fork, so once fork starts inserting children of
	// protected processes, an exec into an unprotected image already drops the
	// entry, an exit already removes it and a child that gives up root already
	// loses it (the protected set and the fork budget are filled before any
	// probe attaches). The UID calls are optional: a kernel that rejects one
	// leaves the refresh to drop the entry of a child that changed its user.
	{funcName: "trace_sched_process_exec", group: "sched", name: "sched_process_exec"},
	{funcName: "trace_sched_process_exit", group: "sched", name: "sched_process_exit"},
	{funcName: "trace_sys_exit_setuid", group: "syscalls", name: "sys_exit_setuid", optional: true, maintenance: true},
	{funcName: "trace_sys_exit_setreuid", group: "syscalls", name: "sys_exit_setreuid", optional: true, maintenance: true},
	{funcName: "trace_sys_exit_setresuid", group: "syscalls", name: "sys_exit_setresuid", optional: true, maintenance: true},
	{funcName: "trace_exec_late", group: "sched", name: "sched_process_exec", as: "sched_process_exec_late", raw: true, optional: true},
	{funcName: "trace_sched_process_fork", group: "sched", name: "sched_process_fork", raw: true},
	{funcName: "trace_sys_enter_kill", group: "syscalls", name: "sys_enter_kill"},
	{funcName: "trace_sys_enter_prctl", group: "syscalls", name: "sys_enter_prctl"},
	// Signals to another process that do not come from kill.
	{funcName: "trace_sys_enter_tgkill", group: "syscalls", name: "sys_enter_tgkill", optional: true},
	{funcName: "trace_sys_enter_tkill", group: "syscalls", name: "sys_enter_tkill", optional: true},
	{funcName: "trace_sys_enter_rt_sigqueueinfo", group: "syscalls", name: "sys_enter_rt_sigqueueinfo", optional: true},
	{funcName: "trace_sys_enter_rt_tgsigqueueinfo", group: "syscalls", name: "sys_enter_rt_tgsigqueueinfo", optional: true},
	{funcName: "trace_sys_enter_pidfd_send_signal", group: "syscalls", name: "sys_enter_pidfd_send_signal", optional: true, mayBeAbsent: true},
	// The dispatchers of the 32-bit and x32 calls. Without the first one the program goes on
	// each function of ia32Syscalls.
	{funcName: "trace_ia32_sys_call", group: "kprobe", name: "ia32_sys_call", kprobe: true, instead: []string{"trace_ia32_sys_functions"}, optional: true, mayBeAbsent: true},
	{funcName: "trace_x32_sys_call", group: "kprobe", name: "x32_sys_call", kprobe: true, optional: true, mayBeAbsent: true},

	// File
	{funcName: "trace_sys_enter_openat", group: "syscalls", name: "sys_enter_openat", kprobeTwin: true},
	{funcName: "trace_sys_enter_unlinkat", group: "syscalls", name: "sys_enter_unlinkat", kprobeTwin: true},
	{funcName: "trace_sys_enter_renameat2", group: "syscalls", name: "sys_enter_renameat2", kprobeTwin: true},
	{funcName: "trace_sys_enter_fchmodat", group: "syscalls", name: "sys_enter_fchmodat", kprobeTwin: true},
	{funcName: "trace_sys_enter_fchownat", group: "syscalls", name: "sys_enter_fchownat", kprobeTwin: true},
	// The same events from the syscalls that bypassed the *at hooks.
	{funcName: "trace_sys_enter_openat2", group: "syscalls", name: "sys_enter_openat2", kprobeTwin: true, optional: true},
	{funcName: "trace_sys_enter_open", group: "syscalls", name: "sys_enter_open", kprobeTwin: true, optional: true, mayBeAbsent: true},
	{funcName: "trace_sys_enter_creat", group: "syscalls", name: "sys_enter_creat", kprobeTwin: true, optional: true, mayBeAbsent: true},
	{funcName: "trace_sys_enter_unlink", group: "syscalls", name: "sys_enter_unlink", kprobeTwin: true, optional: true, mayBeAbsent: true},
	{funcName: "trace_sys_enter_rename", group: "syscalls", name: "sys_enter_rename", kprobeTwin: true, optional: true, mayBeAbsent: true},
	{funcName: "trace_sys_enter_renameat", group: "syscalls", name: "sys_enter_renameat", kprobeTwin: true, optional: true, mayBeAbsent: true},
	{funcName: "trace_sys_enter_chmod", group: "syscalls", name: "sys_enter_chmod", kprobeTwin: true, optional: true, mayBeAbsent: true},
	{funcName: "trace_sys_enter_fchmodat2", group: "syscalls", name: "sys_enter_fchmodat2", kprobeTwin: true, optional: true, mayBeAbsent: true},
	// link and symlink are rename events: a file gets one more name.
	{funcName: "trace_sys_enter_linkat", group: "syscalls", name: "sys_enter_linkat", kprobeTwin: true, optional: true},
	{funcName: "trace_sys_enter_link", group: "syscalls", name: "sys_enter_link", kprobeTwin: true, optional: true, mayBeAbsent: true},
	{funcName: "trace_sys_enter_symlinkat", group: "syscalls", name: "sys_enter_symlinkat", kprobeTwin: true, optional: true},
	{funcName: "trace_sys_enter_symlink", group: "syscalls", name: "sys_enter_symlink", kprobeTwin: true, optional: true, mayBeAbsent: true},
	{funcName: "trace_sys_enter_fchmod", group: "syscalls", name: "sys_enter_fchmod", optional: true},
	{funcName: "trace_sys_enter_fchown", group: "syscalls", name: "sys_enter_fchown", optional: true},
	{funcName: "trace_sys_enter_chown", group: "syscalls", name: "sys_enter_chown", kprobeTwin: true, optional: true, mayBeAbsent: true},
	{funcName: "trace_sys_enter_lchown", group: "syscalls", name: "sys_enter_lchown", kprobeTwin: true, optional: true, mayBeAbsent: true},

	// Exec, unlink, rename, chmod and chown whose path the entry probe could not
	// read: read again when the exec is done or the call returns. The kernel
	// holds an event for it only once all of them are attached (armOpenResult).
	{funcName: "trace_sys_exit_execveat", group: "syscalls", name: "sys_exit_execveat", optional: true},
	{funcName: "trace_sys_exit_unlinkat", group: "syscalls", name: "sys_exit_unlinkat", optional: true},
	{funcName: "trace_sys_exit_renameat2", group: "syscalls", name: "sys_exit_renameat2", optional: true},
	{funcName: "trace_sys_exit_fchmodat", group: "syscalls", name: "sys_exit_fchmodat", optional: true},
	{funcName: "trace_sys_exit_fchownat", group: "syscalls", name: "sys_exit_fchownat", optional: true},
	{funcName: "trace_sys_exit_unlink", group: "syscalls", name: "sys_exit_unlink", optional: true, mayBeAbsent: true},
	{funcName: "trace_sys_exit_rename", group: "syscalls", name: "sys_exit_rename", optional: true, mayBeAbsent: true},
	{funcName: "trace_sys_exit_renameat", group: "syscalls", name: "sys_exit_renameat", optional: true, mayBeAbsent: true},
	{funcName: "trace_sys_exit_chmod", group: "syscalls", name: "sys_exit_chmod", optional: true, mayBeAbsent: true},
	{funcName: "trace_sys_exit_fchmodat2", group: "syscalls", name: "sys_exit_fchmodat2", optional: true, mayBeAbsent: true},
	{funcName: "trace_sys_exit_chown", group: "syscalls", name: "sys_exit_chown", optional: true, mayBeAbsent: true},
	{funcName: "trace_sys_exit_lchown", group: "syscalls", name: "sys_exit_lchown", optional: true, mayBeAbsent: true},

	// The path of the file an open reached, behind a symbolic link too, and the opens
	// that no probe above sees. Every open of the host passes it, so it waits for a
	// policy, and so do those that may not create their file.
	{funcName: "trace_opened_file", group: "kprobe", name: "security_file_open", kprobe: true, onDemand: killRoutes.needOpenFiles, optional: true},
	{funcName: "trace_refused_create", group: "fexit", name: "security_path_mknod", onDemand: killRoutes.needOpenFiles, optional: true},

	// An unlink, a rename and a link through io_uring, which no system call asks for. Every
	// such call of the host passes here. A policy with full coverage matches them, and Kill
	// blocking refuses them for one with standard coverage too.
	{funcName: "trace_uring_unlink", group: "kprobe", name: "security_path_unlink", kprobe: true, onDemand: killRoutes.needUnlinks, optional: true, mayBeAbsent: true},
	{funcName: "trace_uring_unlink", group: "kprobe", name: "security_path_rmdir", kprobe: true, onDemand: killRoutes.needUnlinks, optional: true, mayBeAbsent: true},
	{funcName: "trace_uring_rename", group: "kprobe", name: "security_path_rename", kprobe: true, onDemand: killRoutes.needRenames, optional: true, mayBeAbsent: true},
	{funcName: "trace_uring_link", group: "kprobe", name: "security_path_link", kprobe: true, onDemand: killRoutes.needRenames, optional: true, mayBeAbsent: true},
	{funcName: "trace_uring_symlink", group: "kprobe", name: "security_path_symlink", kprobe: true, onDemand: killRoutes.needRenames, optional: true, mayBeAbsent: true},

	// Network
	{funcName: "trace_sys_enter_connect", group: "syscalls", name: "sys_enter_connect"},
	{funcName: "trace_sys_enter_accept4", group: "syscalls", name: "sys_enter_accept4"},
	// accept, sendmsg, sendmmsg and a send with MSG_FASTOPEN in the protocols, where
	// unix sockets and open connections do not pass. IPv6 may not be loaded. Every
	// connection of a server is an accept, so that one waits for a policy. Every write to
	// a socket passes trace_refused_send, which waits for Kill blocking.
	{funcName: "trace_inet_accept", group: "kprobe", name: "inet_csk_accept", kprobe: true, onDemand: killRoutes.needAccepts, optional: true},
	{funcName: "trace_ipv4_sendmsg", group: "kprobe", name: "udp_sendmsg", kprobe: true, optional: true},
	{funcName: "trace_ipv4_sendmsg", group: "kprobe", name: "raw_sendmsg", kprobe: true, instead: []string{"trace_raw_sendmsg_multi", "trace_raw_sendmsg"}, optional: true},
	{funcName: "trace_ipv4_sendmsg", group: "kprobe", name: "ping_v4_sendmsg", kprobe: true, optional: true},
	{funcName: "trace_ipv6_sendmsg", group: "kprobe", name: "udpv6_sendmsg", kprobe: true, optional: true, mayBeAbsent: true},
	{funcName: "trace_ipv6_sendmsg", group: "kprobe", name: "rawv6_sendmsg", kprobe: true, optional: true, mayBeAbsent: true},
	{funcName: "trace_ipv6_sendmsg", group: "kprobe", name: "ping_v6_sendmsg", kprobe: true, optional: true, mayBeAbsent: true},
	{funcName: "trace_refused_send", group: "fexit", name: "security_socket_sendmsg", onDemand: killRoutes.needRefusedSends, optional: true},
	{funcName: "trace_socket_connect", group: "kprobe", name: "security_socket_connect", kprobe: true, optional: true},
	{funcName: "trace_ipv4_fastopen", group: "kprobe", name: "tcp_v4_connect", kprobe: true, optional: true},
	{funcName: "trace_ipv6_fastopen", group: "kprobe", name: "tcp_v6_connect", kprobe: true, optional: true, mayBeAbsent: true},
	{funcName: "trace_sys_enter_bind", group: "syscalls", name: "sys_enter_bind"},
	{funcName: "trace_sys_enter_socket", group: "syscalls", name: "sys_enter_socket"},
	{funcName: "trace_sys_enter_listen", group: "syscalls", name: "sys_enter_listen"},
	// The same through io_uring: a socket since Linux 5.19, the others since 6.11.
	{funcName: "trace_uring_socket", group: "kprobe", name: "__sys_socket_file", kprobe: true, optional: true, mayBeAbsent: true},
	{funcName: "trace_uring_bind", group: "kprobe", name: "__sys_bind_socket", kprobe: true, optional: true, mayBeAbsent: true},
	{funcName: "trace_uring_listen", group: "kprobe", name: "io_listen", kprobe: true, optional: true, mayBeAbsent: true},

	// Security
	{funcName: "trace_sys_enter_setuid", group: "syscalls", name: "sys_enter_setuid"},
	{funcName: "trace_sys_enter_setgid", group: "syscalls", name: "sys_enter_setgid"},
	// Recorded when the real ID changes or ID 0 is taken with the capability for it.
	{funcName: "trace_sys_enter_setreuid", group: "syscalls", name: "sys_enter_setreuid", optional: true},
	{funcName: "trace_sys_enter_setresuid", group: "syscalls", name: "sys_enter_setresuid", optional: true},
	{funcName: "trace_sys_enter_setregid", group: "syscalls", name: "sys_enter_setregid", optional: true},
	{funcName: "trace_sys_enter_setresgid", group: "syscalls", name: "sys_enter_setresgid", optional: true},
	{funcName: "trace_sys_enter_ptrace", group: "syscalls", name: "sys_enter_ptrace"},
	{funcName: "trace_sys_enter_finit_module", group: "syscalls", name: "sys_enter_finit_module", kprobeTwin: true},
	{funcName: "trace_sys_enter_init_module", group: "syscalls", name: "sys_enter_init_module", kprobeTwin: true},
	{funcName: "trace_sys_enter_mount", group: "syscalls", name: "sys_enter_mount", kprobeTwin: true},
	{funcName: "trace_sys_enter_move_mount", group: "syscalls", name: "sys_enter_move_mount", kprobeTwin: true, optional: true, mayBeAbsent: true},
	{funcName: "trace_sys_enter_umount", group: "syscalls", name: "sys_enter_umount", kprobeTwin: true},
	{funcName: "trace_sys_enter_mprotect", group: "syscalls", name: "sys_enter_mprotect"},
	{funcName: "trace_sys_enter_mmap", group: "syscalls", name: "sys_enter_mmap", optional: true},
	{funcName: "trace_sys_enter_pkey_mprotect", group: "syscalls", name: "sys_enter_pkey_mprotect", optional: true},
	{funcName: "trace_sys_enter_memfd_create", group: "syscalls", name: "sys_enter_memfd_create", kprobeTwin: true},
	{funcName: "trace_sys_enter_dup3", group: "syscalls", name: "sys_enter_dup3"},
	{funcName: "trace_sys_enter_dup2", group: "syscalls", name: "sys_enter_dup2", optional: true, mayBeAbsent: true},
	{funcName: "trace_sys_enter_pipe2", group: "syscalls", name: "sys_enter_pipe2"},
}

// ia32Syscalls are the kernel functions of the 32-bit system calls that have a probe
// above for 64-bit programs, under every name they can have, and brk, the first call
// of most programs. No 64-bit call passes them. A kernel has some of the names.
func ia32Syscalls() []string {
	names := []string{
		"__ia32_sys_brk", "__ia32_sys_mmap_pgoff", "__ia32_compat_sys_ia32_mmap", "__ia32_sys_oldumount",
		"__ia32_compat_sys_socketcall", "__ia32_compat_sys_sendmsg", "__ia32_compat_sys_sendmmsg",
	}
	for _, call := range tracedSyscalls() {
		names = append(names, ia32Functions(call)...)
	}
	return names
}

func ia32Functions(call string) []string {
	return []string{"__ia32_sys_" + call, "__ia32_compat_sys_" + call, "__ia32_sys_" + call + "16"}
}

// tracedSyscalls are the names of the calls with a probe above for 64-bit programs.
func tracedSyscalls() (calls []string) {
	for _, p := range traceProbes {
		if call, ok := strings.CutPrefix(p.name, "sys_enter_"); ok {
			calls = append(calls, call)
		}
	}
	return calls
}

// label names the probe in the status and in the list of attached probes.
func (p traceProbe) label() string {
	if p.as != "" {
		return p.as
	}
	return p.name
}

// optionalTracePrograms lists the trace programs whose verifier rejection
// must not cost the rest of the object.
func optionalTracePrograms() []string {
	var names []string
	for _, p := range traceProbes {
		if p.optional {
			names = append(names, p.funcName)
		}
		names = append(names, p.instead...)
	}
	return names
}

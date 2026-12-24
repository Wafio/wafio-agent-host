//! The hooks of the trace and LSM objects: program, hook, whether the agent runs without it, kprobe twin.
//!
//! A syscall hook takes its kprobe twin where the syscall tracepoint copies user strings before the program runs
//! (Linux 6.19 and later). That copy's retry loop compares a 32-bit context switch count with a 64-bit one and warns
//! once a CPU passed 2^32 switches.

#[cfg(test)]
mod tests;

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, BufRead, BufReader},
    path::Path,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Hook {
    /// The `syscalls` tracepoint of the probe's name.
    Syscall,
    /// The `sched` tracepoint of the probe's name.
    Sched,
    /// The `sched` raw tracepoint of the probe's name.
    RawSched,
    /// A kprobe on the kernel function of the probe's name.
    Kprobe,
    /// An `fexit` program of the kernel function of the probe's name.
    Fexit,
}

impl Hook {
    /// The tracepoint group, as in tracefs, or the kind of the probe in logs.
    pub(crate) fn group(self) -> &'static str {
        match self {
            Self::Syscall => "syscalls",
            Self::Sched | Self::RawSched => "sched",
            Self::Kprobe => "kprobe",
            Self::Fexit => "fexit",
        }
    }
}

/// What a probe on demand waits for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Demand {
    Accepts,
    OpenFiles,
    Unlinks,
    Renames,
    RefusedSends,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct TraceProbe {
    /// The name of the tracepoint or the kernel function.
    pub(crate) name: &'static str,
    pub(crate) hook: Hook,
    /// The program, where it is not `trace_<name>`.
    program: Option<&'static str>,
    /// The programs for a kernel that has the function and refuses a probe on it; the first that attaches counts.
    pub(crate) instead: &'static [&'static str],
    /// Attached only while a policy or Kill blocking needs the events.
    pub(crate) on_demand: Option<Demand>,
    /// The name in the status, where another probe has the same tracepoint.
    label: Option<&'static str>,
    /// A kernel that rejects the program loses this hook only.
    pub(crate) optional: bool,
    /// Some architectures and older kernels lack the syscall or the function, which is then not a missing probe.
    pub(crate) may_be_absent: bool,
    /// Only keeps the protected set current; an object of an older release may lack it.
    pub(crate) maintenance: bool,
    /// The syscall takes a user string, and the object has `trace_ksys_<syscall>` as well.
    pub(crate) kprobe_twin: bool,
}

const fn probe(name: &'static str, hook: Hook) -> TraceProbe {
    TraceProbe {
        name,
        hook,
        program: None,
        instead: &[],
        on_demand: None,
        label: None,
        optional: false,
        may_be_absent: false,
        maintenance: false,
        kprobe_twin: false,
    }
}

const fn syscall(name: &'static str) -> TraceProbe {
    probe(name, Hook::Syscall)
}

/// Every probe on a kernel function is optional.
const fn kprobe(function: &'static str, program: &'static str) -> TraceProbe {
    probe(function, Hook::Kprobe)
        .program_named(program)
        .optional()
}

const fn fexit(function: &'static str, program: &'static str) -> TraceProbe {
    probe(function, Hook::Fexit)
        .program_named(program)
        .optional()
}

impl TraceProbe {
    pub(crate) const fn program_named(mut self, program: &'static str) -> Self {
        self.program = Some(program);
        self
    }

    const fn instead(mut self, programs: &'static [&'static str]) -> Self {
        self.instead = programs;
        self
    }

    const fn on_demand(mut self, demand: Demand) -> Self {
        self.on_demand = Some(demand);
        self
    }

    const fn labelled(mut self, label: &'static str) -> Self {
        self.label = Some(label);
        self
    }

    const fn optional(mut self) -> Self {
        self.optional = true;
        self
    }

    const fn may_be_absent(mut self) -> Self {
        self.may_be_absent = true;
        self
    }

    const fn maintenance(mut self) -> Self {
        self.maintenance = true;
        self
    }

    const fn twin(mut self) -> Self {
        self.kprobe_twin = true;
        self
    }

    /// The name in the status and in the list of attached probes.
    pub(crate) fn label(&self) -> &'static str {
        self.label.unwrap_or(self.name)
    }

    /// The program of the object that runs on the hook.
    pub(crate) fn program(&self) -> String {
        self.program
            .map_or_else(|| format!("trace_{}", self.name), str::to_owned)
    }

    /// `openat` of `sys_enter_openat`.
    fn syscall_name(&self) -> &'static str {
        self.name.trim_start_matches("sys_enter_")
    }

    pub(crate) fn twin_program(&self) -> String {
        format!("trace_ksys_{}", self.syscall_name())
    }
}

/// In attach order. The exec, exit and UID exit probes come before the fork probe: once fork adds the children of
/// protected processes, an entry must already be able to leave again.
pub(crate) const TRACE_PROBES: [TraceProbe; 101] = [
    syscall("sys_exit_execve"),
    syscall("sys_exit_connect"),
    syscall("sys_enter_sendto"),
    syscall("sys_enter_bpf"),
    syscall("sys_enter_execve").twin(),
    syscall("sys_enter_execveat").twin(),
    probe("sched_process_exec", Hook::Sched),
    probe("sched_process_exit", Hook::Sched),
    syscall("sys_exit_setuid").optional().maintenance(),
    syscall("sys_exit_setreuid").optional().maintenance(),
    syscall("sys_exit_setresuid").optional().maintenance(),
    probe("sched_process_exec", Hook::RawSched)
        .program_named("trace_exec_late")
        .labelled("sched_process_exec_late")
        .optional(),
    probe("sched_process_fork", Hook::RawSched),
    syscall("sys_enter_kill"),
    syscall("sys_enter_prctl"),
    syscall("sys_enter_tgkill").optional(),
    syscall("sys_enter_tkill").optional(),
    syscall("sys_enter_rt_sigqueueinfo").optional(),
    syscall("sys_enter_rt_tgsigqueueinfo").optional(),
    syscall("sys_enter_pidfd_send_signal")
        .optional()
        .may_be_absent(),
    kprobe("ia32_sys_call", "trace_ia32_sys_call")
        .instead(&["trace_ia32_sys_functions"])
        .may_be_absent(),
    kprobe("x32_sys_call", "trace_x32_sys_call").may_be_absent(),
    syscall("sys_enter_openat").twin(),
    syscall("sys_enter_unlinkat").twin(),
    syscall("sys_enter_renameat2").twin(),
    syscall("sys_enter_fchmodat").twin(),
    syscall("sys_enter_fchownat").twin(),
    syscall("sys_enter_openat2").twin().optional(),
    syscall("sys_enter_open").twin().optional().may_be_absent(),
    syscall("sys_enter_creat").twin().optional().may_be_absent(),
    syscall("sys_enter_unlink")
        .twin()
        .optional()
        .may_be_absent(),
    syscall("sys_enter_rename")
        .twin()
        .optional()
        .may_be_absent(),
    syscall("sys_enter_renameat")
        .twin()
        .optional()
        .may_be_absent(),
    syscall("sys_enter_chmod").twin().optional().may_be_absent(),
    syscall("sys_enter_fchmodat2")
        .twin()
        .optional()
        .may_be_absent(),
    syscall("sys_enter_linkat").twin().optional(),
    syscall("sys_enter_link").twin().optional().may_be_absent(),
    syscall("sys_enter_symlinkat").twin().optional(),
    syscall("sys_enter_symlink")
        .twin()
        .optional()
        .may_be_absent(),
    syscall("sys_enter_fchmod").optional(),
    syscall("sys_enter_fchown").optional(),
    syscall("sys_enter_chown").twin().optional().may_be_absent(),
    syscall("sys_enter_lchown")
        .twin()
        .optional()
        .may_be_absent(),
    syscall("sys_exit_execveat").optional(),
    syscall("sys_exit_unlinkat").optional(),
    syscall("sys_exit_renameat2").optional(),
    syscall("sys_exit_fchmodat").optional(),
    syscall("sys_exit_fchownat").optional(),
    syscall("sys_exit_unlink").optional().may_be_absent(),
    syscall("sys_exit_rename").optional().may_be_absent(),
    syscall("sys_exit_renameat").optional().may_be_absent(),
    syscall("sys_exit_chmod").optional().may_be_absent(),
    syscall("sys_exit_fchmodat2").optional().may_be_absent(),
    syscall("sys_exit_chown").optional().may_be_absent(),
    syscall("sys_exit_lchown").optional().may_be_absent(),
    kprobe("security_file_open", "trace_opened_file").on_demand(Demand::OpenFiles),
    fexit("security_path_mknod", "trace_refused_create").on_demand(Demand::OpenFiles),
    kprobe("security_path_unlink", "trace_uring_unlink")
        .on_demand(Demand::Unlinks)
        .may_be_absent(),
    kprobe("security_path_rmdir", "trace_uring_unlink")
        .on_demand(Demand::Unlinks)
        .may_be_absent(),
    kprobe("security_path_rename", "trace_uring_rename")
        .on_demand(Demand::Renames)
        .may_be_absent(),
    kprobe("security_path_link", "trace_uring_link")
        .on_demand(Demand::Renames)
        .may_be_absent(),
    kprobe("security_path_symlink", "trace_uring_symlink")
        .on_demand(Demand::Renames)
        .may_be_absent(),
    syscall("sys_exit_openat").optional(),
    syscall("sys_exit_openat2").optional(),
    syscall("sys_exit_open").optional().may_be_absent(),
    syscall("sys_exit_creat").optional().may_be_absent(),
    syscall("sys_enter_connect"),
    syscall("sys_enter_accept4"),
    kprobe("inet_csk_accept", "trace_inet_accept").on_demand(Demand::Accepts),
    kprobe("udp_sendmsg", "trace_ipv4_sendmsg"),
    kprobe("raw_sendmsg", "trace_ipv4_sendmsg").instead(&["trace_raw_sendmsg"]),
    kprobe("ping_v4_sendmsg", "trace_ipv4_sendmsg"),
    kprobe("udpv6_sendmsg", "trace_ipv6_sendmsg").may_be_absent(),
    kprobe("rawv6_sendmsg", "trace_ipv6_sendmsg").may_be_absent(),
    kprobe("ping_v6_sendmsg", "trace_ipv6_sendmsg").may_be_absent(),
    fexit("security_socket_sendmsg", "trace_refused_send").on_demand(Demand::RefusedSends),
    kprobe("security_socket_connect", "trace_socket_connect"),
    kprobe("tcp_v4_connect", "trace_ipv4_fastopen"),
    kprobe("tcp_v6_connect", "trace_ipv6_fastopen").may_be_absent(),
    syscall("sys_enter_bind"),
    syscall("sys_enter_socket"),
    syscall("sys_enter_listen"),
    syscall("sys_enter_setuid"),
    syscall("sys_enter_setgid"),
    syscall("sys_enter_setreuid").optional(),
    syscall("sys_enter_setresuid").optional(),
    syscall("sys_enter_setregid").optional(),
    syscall("sys_enter_setresgid").optional(),
    syscall("sys_enter_ptrace"),
    syscall("sys_enter_finit_module").twin(),
    syscall("sys_enter_init_module").twin(),
    syscall("sys_enter_mount").twin(),
    syscall("sys_enter_move_mount")
        .twin()
        .optional()
        .may_be_absent(),
    syscall("sys_enter_umount").twin(),
    syscall("sys_enter_mprotect"),
    syscall("sys_enter_mmap").optional(),
    syscall("sys_enter_pkey_mprotect").optional(),
    syscall("sys_enter_memfd_create").twin(),
    syscall("sys_enter_dup3"),
    syscall("sys_enter_dup2").optional().may_be_absent(),
    syscall("sys_enter_pipe2"),
];

/// Each program of the LSM object and its hook, in attach order. All are optional: a kernel that refuses one keeps
/// the others (`bpf_d_path`, in exec and open, needs 5.11).
pub(crate) const LSM_PROGRAMS: [(&str, &str); 17] = [
    ("wafio_lsm_exec", "bprm_check_security"),
    ("wafio_lsm_open", "file_open"),
    ("wafio_lsm_create", "path_mknod"),
    ("wafio_lsm_truncate", "path_truncate"),
    ("wafio_lsm_connect", "socket_connect"),
    ("wafio_lsm_send", "socket_sendmsg"),
    ("wafio_lsm_module_file", "kernel_read_file"),
    ("wafio_lsm_module_data", "kernel_load_data"),
    ("wafio_lsm_bpf", "bpf"),
    ("wafio_lsm_unlink", "path_unlink"),
    ("wafio_lsm_rmdir", "path_rmdir"),
    ("wafio_lsm_rename", "path_rename"),
    ("wafio_lsm_link", "path_link"),
    ("wafio_lsm_symlink", "path_symlink"),
    ("wafio_lsm_chmod", "path_chmod"),
    ("wafio_lsm_chown", "path_chown"),
    ("wafio_lsm_socket", "socket_create"),
];

pub(crate) fn lsm_hook(program: &str) -> Option<&'static str> {
    let entry = LSM_PROGRAMS.iter().find(|(name, _)| *name == program);
    entry.map(|(_, hook)| *hook)
}

/// The `fentry` and `fexit` programs of the trace object, with the kernel function each is loaded for.
const FUNCTION_PROGRAMS: [(&str, &str); 3] = [
    ("trace_refused_create", "security_path_mknod"),
    ("trace_raw_sendmsg", "raw_sendmsg"),
    ("trace_refused_send", "security_socket_sendmsg"),
];

pub(crate) fn kernel_function(program: &str) -> Option<&'static str> {
    let entry = FUNCTION_PROGRAMS.iter().find(|(name, _)| *name == program);
    entry.map(|(_, function)| *function)
}

/// The multi-kprobe of `raw_sendmsg`: aya has no multi link, and the `fentry` program does its work.
pub(crate) const MULTI_ONLY: &str = "trace_raw_sendmsg_multi";

/// The program that probes each of [`ia32_functions`] where the dispatcher takes no probe.
pub(crate) const IA32_PROGRAM: &str = "trace_ia32_sys_functions";

/// The kernel functions of the 32-bit calls that have a probe above for 64-bit programs, under every name they can
/// have, and `brk`, the first call of most programs. No 64-bit call passes them. A kernel has some of the names.
pub(crate) fn ia32_functions() -> Vec<String> {
    let mut names: Vec<String> = [
        "__ia32_sys_brk",
        "__ia32_sys_mmap_pgoff",
        "__ia32_compat_sys_ia32_mmap",
        "__ia32_sys_oldumount",
        "__ia32_compat_sys_socketcall",
        "__ia32_compat_sys_sendmsg",
        "__ia32_compat_sys_sendmmsg",
    ]
    .map(str::to_owned)
    .to_vec();
    let calls = TRACE_PROBES
        .iter()
        .filter_map(|probe| probe.name.strip_prefix("sys_enter_"));
    for call in calls {
        names.extend([
            format!("__ia32_sys_{call}"),
            format!("__ia32_compat_sys_{call}"),
            format!("__ia32_sys_{call}16"),
        ]);
    }
    names
}

/// Which of `names` a symbol table (`/proc/kallsyms`) names as functions. It hides their addresses from a process
/// without `CAP_SYSLOG`, not their names.
pub(crate) fn functions_in(table: impl BufRead, names: &[String]) -> io::Result<BTreeSet<String>> {
    let wanted: BTreeSet<&str> = names.iter().map(String::as_str).collect();
    let mut found = BTreeSet::new();
    for line in table.lines() {
        let line = line?;
        // `address type name [module]`
        let mut fields = line.split_whitespace().skip(1);
        let (Some(kind), Some(name)) = (fields.next(), fields.next()) else {
            continue;
        };
        if kind.contains(['t', 'T', 'w', 'W']) && wanted.contains(name) {
            found.insert(name.to_owned());
        }
    }
    Ok(found)
}

pub(crate) fn kernel_functions(names: &[String]) -> io::Result<BTreeSet<String>> {
    functions_in(BufReader::new(fs::File::open("/proc/kallsyms")?), names)
}

/// Probe name to the syscall wrapper its kprobe twin attaches to.
pub(crate) type KprobeSymbols = BTreeMap<&'static str, String>;

/// Which probes run as their kprobe twin. Only the `x86_64` twins are built: they read the registers of that
/// architecture.
pub(crate) fn kprobe_symbols(
    architecture: &str,
    has_program: impl Fn(&str) -> bool,
    copies_user: impl Fn(&str, &str) -> bool,
) -> KprobeSymbols {
    if architecture != "x86_64" {
        return KprobeSymbols::new();
    }
    TRACE_PROBES
        .iter()
        .filter(|probe| probe.kprobe_twin && has_program(&probe.twin_program()))
        .filter(|probe| copies_user(probe.hook.group(), probe.name))
        .map(|probe| (probe.name, format!("__x64_sys_{}", probe.syscall_name())))
        .collect()
}

/// Whether a tracepoint format has a field copied from user memory: `__data_loc char[] __<argument>_val`.
fn format_copies_user(format: &str) -> bool {
    format.lines().any(|line| {
        let line = line.trim();
        if !line.starts_with("field:__data_loc") {
            return false;
        }
        let declaration = line.split(';').next().unwrap_or_default();
        let field = declaration.rsplit([' ', '\t']).next().unwrap_or_default();
        field.starts_with("__") && field.ends_with("_val")
    })
}

/// `false` when tracefs cannot be read: the probe then stays a tracepoint.
pub(crate) fn tracepoint_copies_user(group: &str, name: &str) -> bool {
    ["/sys/kernel/tracing", "/sys/kernel/debug/tracing"]
        .iter()
        .find_map(|root| {
            let format = Path::new(root).join("events").join(group).join(name);
            fs::read_to_string(format.join("format")).ok()
        })
        .is_some_and(|format| format_copies_user(&format))
}

/// Whether the kernel may hold opens back for their result: every attached open probe has its exit probe attached,
/// and there is one. An open without it would wait for the thread's next open or exit.
pub(crate) fn open_results_ready(attached: &[String]) -> bool {
    let attached_to = |name: String| attached.contains(&name);
    let mut entered = false;
    for syscall in ["openat", "openat2", "open", "creat"] {
        if attached_to(format!("sys_enter_{syscall}")) {
            if !attached_to(format!("sys_exit_{syscall}")) {
                return false;
            }
            entered = true;
        }
    }
    entered
}

/// Whether forked children may inherit a protected entry: without the exec and exit probes a child would keep it
/// through any exec, and past its own end.
pub(crate) fn protection_inherited(attached: &[String]) -> bool {
    ["sched_process_exec", "sched_process_exit"]
        .iter()
        .all(|probe| attached.iter().any(|name| name == probe))
}

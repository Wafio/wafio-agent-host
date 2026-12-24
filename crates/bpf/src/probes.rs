//! The hooks of the trace and LSM objects: program, hook, whether the agent runs without it, kprobe twin.
//!
//! A syscall hook takes its kprobe twin where the syscall tracepoint copies user strings before the program runs
//! (Linux 6.19 and later). That copy's retry loop compares a 32-bit context switch count with a 64-bit one and warns
//! once a CPU passed 2^32 switches.

#[cfg(test)]
mod tests;

use std::{collections::BTreeMap, fs, path::Path};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Hook {
    /// The `syscalls` tracepoint of the probe's name.
    Syscall,
    /// The `sched` tracepoint of the probe's name.
    Sched,
    /// The `sched` raw tracepoint of the probe's name.
    RawSched,
}

impl Hook {
    /// The tracepoint group, as in tracefs.
    pub(crate) fn group(self) -> &'static str {
        match self {
            Self::Syscall => "syscalls",
            Self::Sched | Self::RawSched => "sched",
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct TraceProbe {
    /// The name of the tracepoint; status and logs call the probe by it.
    pub(crate) name: &'static str,
    pub(crate) hook: Hook,
    /// A kernel that rejects the program loses this hook only.
    pub(crate) optional: bool,
    /// Some architectures and older kernels lack the syscall, which is then not a missing probe.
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
        optional: false,
        may_be_absent: false,
        maintenance: false,
        kprobe_twin: false,
    }
}

const fn syscall(name: &'static str) -> TraceProbe {
    probe(name, Hook::Syscall)
}

impl TraceProbe {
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

    /// The program of the object that runs on the tracepoint.
    pub(crate) fn program(&self) -> String {
        format!("trace_{}", self.name)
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
pub(crate) const TRACE_PROBES: [TraceProbe; 47] = [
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
    probe("sched_process_fork", Hook::RawSched),
    syscall("sys_enter_kill"),
    syscall("sys_enter_prctl"),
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
    syscall("sys_exit_openat").optional(),
    syscall("sys_exit_openat2").optional(),
    syscall("sys_exit_open").optional().may_be_absent(),
    syscall("sys_exit_creat").optional().may_be_absent(),
    syscall("sys_enter_connect"),
    syscall("sys_enter_accept4"),
    syscall("sys_enter_bind"),
    syscall("sys_enter_socket"),
    syscall("sys_enter_listen"),
    syscall("sys_enter_setuid"),
    syscall("sys_enter_setgid"),
    syscall("sys_enter_ptrace"),
    syscall("sys_enter_finit_module").twin(),
    syscall("sys_enter_init_module").twin(),
    syscall("sys_enter_mount").twin(),
    syscall("sys_enter_umount").twin(),
    syscall("sys_enter_mprotect"),
    syscall("sys_enter_memfd_create").twin(),
    syscall("sys_enter_dup3"),
    syscall("sys_enter_pipe2"),
];

/// Each program of the LSM object and its hook, in attach order. All are optional: a kernel that refuses one keeps
/// the others (`bpf_d_path`, in exec and open, needs 5.11).
pub(crate) const LSM_PROGRAMS: [(&str, &str); 15] = [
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

//! The kinds of events the trace object exports.

use std::fmt;

use serde::{Serialize, Serializer};

/// Name of the agent's own report that the kernel dropped events.
pub const EVENTS_LOST: &str = "trace_events_lost";
/// Name of the agent's own report that the kernel held back low events to keep room in the ring.
pub const EVENTS_SHED: &str = "trace_events_shed";

/// A set of categories; most kinds have one.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Category(u8);

impl Category {
    pub const PROCESS: Self = Self(1);
    pub const FILE: Self = Self(1 << 1);
    pub const NETWORK: Self = Self(1 << 2);
    pub const SECURITY: Self = Self(1 << 3);
    pub const CONTAINER: Self = Self(1 << 4);

    const NAMES: [(Self, &'static str); 5] = [
        (Self::PROCESS, "process"),
        (Self::FILE, "file"),
        (Self::NETWORK, "network"),
        (Self::SECURITY, "security"),
        (Self::CONTAINER, "container"),
    ];

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub const fn intersects(self, other: Self) -> bool {
        self.0 & other.0 != 0
    }

    /// One category by its name.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::NAMES
            .into_iter()
            .find_map(|(category, known)| (known == name).then_some(category))
    }
}

/// The names joined with commas, `unknown` for the empty set.
impl fmt::Display for Category {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut separator = "";
        for (category, name) in Self::NAMES {
            if self.intersects(category) {
                write!(f, "{separator}{name}")?;
                separator = ",";
            }
        }
        if separator.is_empty() {
            f.write_str("unknown")?;
        }
        Ok(())
    }
}

impl Serialize for Category {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EventKind {
    pub id: u32,
    pub name: &'static str,
    pub category: Category,
    pub description: &'static str,
}

impl EventKind {
    pub const EXECVE: u32 = 1;
    pub const EXECVEAT: u32 = 2;
    pub const OPENAT: u32 = 3;
    pub const CONNECT: u32 = 4;
    pub const ACCEPT: u32 = 5;
    pub const CLONE: u32 = 6;
    pub const EXIT: u32 = 7;
    pub const KILL: u32 = 8;
    pub const UNLINK: u32 = 9;
    pub const RENAME: u32 = 10;
    pub const CHMOD: u32 = 11;
    pub const CHOWN: u32 = 12;
    pub const SETUID: u32 = 13;
    pub const SETGID: u32 = 14;
    pub const PTRACE: u32 = 15;
    pub const MOUNT: u32 = 16;
    pub const UMOUNT: u32 = 17;
    pub const FINIT_MODULE: u32 = 18;
    pub const MPROTECT: u32 = 19;
    pub const BIND: u32 = 20;
    pub const SOCKET: u32 = 21;
    pub const LISTEN: u32 = 22;
    pub const DUP3: u32 = 23;
    pub const PIPE2: u32 = 24;
    pub const PRCTL: u32 = 25;
    pub const MEMFD_CREATE: u32 = 26;
    pub const INIT_MODULE: u32 = 27;
    pub const SENDTO: u32 = 28;
    pub const BPF: u32 = 29;
    pub const EXEC_EXIT: u32 = 30;
    pub const CONNECT_EXIT: u32 = 31;
}

const fn kind(
    id: u32,
    name: &'static str,
    category: Category,
    description: &'static str,
) -> EventKind {
    EventKind {
        id,
        name,
        category,
        description,
    }
}

const PROCESS: Category = Category::PROCESS;
const FILE: Category = Category::FILE;
const NETWORK: Category = Category::NETWORK;
const SECURITY: Category = Category::SECURITY;

/// In the order of the ids, which start at 1.
pub static EVENT_KINDS: [EventKind; 31] = [
    kind(1, "execve", PROCESS, "Process executed a command"),
    kind(2, "execveat", PROCESS, "Process executed a command (at)"),
    kind(3, "openat", FILE, "File opened or created"),
    kind(4, "connect", NETWORK, "Outbound connection initiated"),
    kind(5, "accept", NETWORK, "Inbound connection accepted"),
    kind(6, "clone", PROCESS, "Process forked / cloned"),
    kind(7, "exit", PROCESS, "Process exited"),
    kind(8, "kill", PROCESS, "Signal sent to process"),
    kind(9, "unlink", FILE, "File or directory deleted"),
    kind(10, "rename", FILE, "File or directory renamed"),
    kind(
        11,
        "chmod",
        FILE.union(SECURITY),
        "File permissions changed",
    ),
    kind(12, "chown", FILE.union(SECURITY), "File ownership changed"),
    kind(13, "setuid", SECURITY, "User ID change requested"),
    kind(14, "setgid", SECURITY, "Group ID change requested"),
    kind(
        15,
        "ptrace",
        SECURITY,
        "Process trace / debug (injection risk)",
    ),
    kind(
        16,
        "mount",
        SECURITY.union(Category::CONTAINER),
        "Filesystem mounted",
    ),
    kind(17, "umount", SECURITY, "Filesystem unmounted"),
    kind(18, "finit_module", SECURITY, "Kernel module loaded"),
    kind(19, "mprotect", SECURITY, "Memory protection changed (W^X)"),
    kind(20, "bind", NETWORK, "Port bound"),
    kind(21, "socket", NETWORK, "Socket created"),
    kind(22, "listen", NETWORK, "Socket started listening"),
    kind(
        23,
        "dup3",
        PROCESS,
        "File descriptor duplicated to stdin/out/err",
    ),
    kind(24, "pipe2", PROCESS, "Pipe created"),
    kind(25, "prctl", SECURITY, "Process control operation"),
    kind(
        26,
        "memfd_create",
        SECURITY,
        "Memory-backed file creation requested",
    ),
    kind(
        27,
        "init_module",
        SECURITY,
        "Kernel module loaded (raw image)",
    ),
    kind(
        28,
        "sendto",
        NETWORK,
        "UDP datagram sent (unconnected-socket egress)",
    ),
    kind(
        29,
        "bpf",
        SECURITY,
        "bpf() syscall \u{2014} BPF program/map manipulation",
    ),
    kind(
        30,
        "exec_exit",
        PROCESS,
        "execve() returned \u{2014} success vs failure (ret_val)",
    ),
    kind(
        31,
        "connect_exit",
        NETWORK,
        "connect() returned \u{2014} success vs failure (ret_val)",
    ),
];

pub fn event_kind(id: u32) -> Option<&'static EventKind> {
    EVENT_KINDS.get(usize::try_from(id).ok()?.checked_sub(1)?)
}

/// By its name in any case, as policies and the trace config write it.
pub(super) fn kind_named(name: &str) -> Option<&'static EventKind> {
    EVENT_KINDS
        .iter()
        .find(|kind| name.eq_ignore_ascii_case(kind.name))
}

//! Keys and values of the trace object (`wafio_trace.h`, `wafio_trace.c`).

use std::borrow::Cow;

use super::c_structs;

/// Records of objects built before `proc_flags` and `aux` end here.
const EVENT_SIZE_WITHOUT_TAIL: usize = 1432;

/// `ProtectedImage::flags`: which processes of the image count as protected.
pub const PROTECT_ANY: u64 = 1;
pub const PROTECT_ROOT: u64 = 2;
pub const PROTECT_UNIT: u64 = 4;
pub const PROTECT_KEEP_ON_SETUID: u64 = 8;

/// Slots of `ProtectMaps::fork_budget`.
pub const FORK_BUDGET_LEFT: u32 = 0;
pub const FORK_BUDGET_REFUSED: u32 = 1;
pub const FORK_BUDGET_LIMIT: u32 = 2;

/// Bits of `WafioEvent::proc_flags`. The process is init or in the protected set.
pub const PROC_PROTECTED: u32 = 1;
/// An argument other than the path could not be read; of an `openat2` the flags, and `flags` holds `O_RDWR`.
pub const EVENT_ARGS_UNREADABLE: u32 = 1 << 8;
/// A rename: `detail` is the old directory descriptor, `aux` the new one. A chown: `aux` is its descriptor.
pub const EVENT_DIRFDS: u32 = 1 << 9;
/// `ret_val` holds the result of the open, and the first 8 bytes of `addr` the kernel time it returned.
pub const EVENT_OPEN_RESULT: u32 = 1 << 10;
/// The path was read when the call returned, or is empty because it could not be read at all.
pub const EVENT_PATH_LATE: u32 = 1 << 11;
/// The path is longer than `filename`. `args` holds the rest from [`PATH_TAIL_OFFSET`] on: the length of the whole path
/// as a `u32`, 0 when it is not known, 4 empty bytes, then its last [`PATH_TAIL`] bytes with the terminating zero.
pub const EVENT_PATH_CUT: u32 = 1 << 12;
/// `args` holds the directory a relative path starts from: its names, the last one first, in slots of
/// [`DIRECTORY_NAME`] bytes, one empty at a mount point. A rename and an exec use the slots from
/// [`DIRECTORY_SECOND_HALF`] on.
pub const EVENT_DIRECTORY: u32 = 1 << 13;
/// A rename: the new path did not fit `args`.
pub const EVENT_ARGS_CUT: u32 = 1 << 14;
/// The kernel saw which file the open reached; a path other than `filename` follows the event in the record.
pub const EVENT_FILE: u32 = 1 << 15;
/// The path of that file is not known.
pub const EVENT_NAMELESS: u32 = 1 << 16;
/// The call gives no right on the host: it was made in a user namespace.
pub const EVENT_NO_HOST_RIGHT: u32 = 1 << 17;
/// The bits above hold the `CALL_*` behind the event, 0 for one of the calls its type always stood for.
pub const EVENT_CALL_SHIFT: u32 = 24;

pub const PATH_TAIL_OFFSET: usize = 640;
pub const PATH_TAIL: usize = 256;
pub const DIRECTORY_NAME: usize = 64;
pub const DIRECTORY_SLOTS: usize = 16;
pub const DIRECTORY_SECOND_HALF: usize = 8;

pub const CALL_SETREUID: u32 = 1;
pub const CALL_SETRESUID: u32 = 2;
pub const CALL_SETREGID: u32 = 3;
pub const CALL_SETRESGID: u32 = 4;
pub const CALL_DUP2: u32 = 5;
pub const CALL_MMAP: u32 = 6;
pub const CALL_PKEY_MPROTECT: u32 = 7;
pub const CALL_MOVE_MOUNT: u32 = 8;
pub const CALL_CHOWN: u32 = 9;
pub const CALL_LCHOWN: u32 = 10;
pub const CALL_FCHOWN: u32 = 11;
pub const CALL_FCHMOD: u32 = 12;
pub const CALL_TGKILL: u32 = 13;
/// `flags` is the thread id.
pub const CALL_TKILL: u32 = 14;
pub const CALL_SIGQUEUE: u32 = 15;
/// `flags` is the pidfd.
pub const CALL_PIDFD: u32 = 16;
pub const CALL_SENDMSG: u32 = 17;
pub const CALL_ACCEPT: u32 = 18;
/// A rename event: the old path is the file, the new one the link.
pub const CALL_LINK: u32 = 19;
/// A rename event: the old path is the text of the link.
pub const CALL_SYMLINK: u32 = 20;
pub const CALL_FASTOPEN: u32 = 21;
/// The first 32-bit or x32 call of a process; `flags` is its number.
pub const CALL_ABI32: u32 = 22;
/// Seen when the kernel opened the file.
pub const CALL_OPENED: u32 = 23;
/// Seen when the kernel connected.
pub const CALL_CONNECTED: u32 = 24;
pub const CALL_IA32: u32 = 25;
/// As `CALL_OPENED`, for a file no call named.
pub const CALL_UNASKED: u32 = 26;
pub const CALL_URING: u32 = 27;

/// `TraceEnforceRule::action` and `WafioEvent::action`.
pub const TRACE_ACTION_MONITOR: u32 = 0;
pub const TRACE_ACTION_ALERT: u32 = 1;
pub const TRACE_ACTION_KILL: u32 = 2;
pub const TRACE_ACTION_SIMULATE: u32 = 3;

/// Slots of `RuntimeMaps::open_stats`: opens with their result, then those without one by the reason.
pub const OPEN_RESULT: u32 = 0;
/// The map of waiting opens was full.
pub const OPEN_NO_FULL: u32 = 1;
/// The thread made its next call first.
pub const OPEN_NO_NEXT: u32 = 2;
pub const OPEN_NO_EXIT: u32 = 3;
pub const OPEN_NO_RESTART: u32 = 4;

/// Slots of `RuntimeMaps::priority_stats`.
pub const PRIORITY_ROUTED: u32 = 0;
pub const PRIORITY_FULL: u32 = 1;
pub const PRIORITY_LOST: u32 = 2;

/// Index of the shed counters, beside the event types: events over the share of one user in one cgroup.
pub const SHED_SHARE: u32 = 0;

/// `TracePriorityRule::enabled`: also for the calls that only a policy with full coverage matches.
pub const PRIORITY_RULE_FULL: u32 = 2;
/// Bit of `TraceOpenCtl::defer`: an open waits for the file it reached.
pub const OPEN_FILE: u32 = 2;

/// Values of `priority_names`: the paths a name routes.
pub const PRIORITY_NAME_ANY: u8 = 1;
/// A relative path only.
pub const PRIORITY_NAME_RELATIVE: u8 = 2;
/// A write only, also as the last component.
pub const PRIORITY_NAME_WRITE: u8 = 3;

/// The hash of the names in `priority_names` and `keep_names`: FNV-1a.
pub const FNV64_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
pub const FNV64_PRIME: u64 = 0x0100_0000_01b3;

/// `DeferredSignal::state`.
pub const DEFERRED_NEW: u64 = 0;
/// The kernel works on it.
pub const DEFERRED_CLAIMED: u64 = 1;
pub const DEFERRED_DONE: u64 = 2;

/// `DeferredSignal::result`, which else is 0 or a negative errno. The agent writes this one with the request and waits
/// while it is there, also when `state` is done.
pub const DEFERRED_PENDING: i32 = 1;
/// The process is protected.
pub const DEFERRED_REFUSED: i32 = -1;
pub const DEFERRED_OTHER_PROCESS: i32 = -3;
pub const DEFERRED_EXPIRED: i32 = -110;

/// Values of `trace_keep_names`, by what the name is matched with.
pub const KEEP_NAME: u8 = 1;
pub const KEEP_DIRECTORY: u8 = 2;
pub const KEEP_WRITE: u8 = 4;

c_structs! {
    struct TraceConfig: 32 {
        enabled: u32,
        event_mask_lo: u32,
        min_severity: u32,
        filter_own_pid: u32,
        agent_pid: u32,
        pad: [u32; 3],
    }

    struct TraceEnforceRule: 16 {
        enabled: u32,
        action: u32,
        min_severity: u32,
        policy_id: u32,
    }

    struct TracePriorityRule: 8 {
        enabled: u32,
        min_severity: u32,
    }

    struct TracePriorityCtl: 8 {
        attached: u32,
        open_names: u32,
    }

    struct TraceOpenCtl: 8 {
        defer: u32,
        /// The probes that read a path again at the end of its call are attached.
        late: u32,
    }

    /// One record of the trace rings.
    struct WafioEvent: 1440 {
        timestamp_ns: u64,
        cgroup_id: u64,
        pid: u32,
        tid: u32,
        ppid: u32,
        uid: u32,
        gid: u32,
        event_type: u32,
        severity: u32,
        flags: u32,
        ret_val: i64,
        detail: u32,
        port: u16,
        addr_family: u16,
        addr: [u8; 16],
        comm: [u8; 16],
        filename: [u8; 256],
        args: [u8; 1024],
        parent_comm: [u8; 16],
        grandparent_comm: [u8; 16],
        action: u32,
        policy_id: u32,
        signal_result: i32,
        signal_attempted: u32,
        process_start_ns: u64,
        proc_flags: u32,
        aux: u32,
    }

    /// An event that waits for the end of its call. `file` is the path the open reached.
    struct TraceHeld: 1696 {
        event: WafioEvent,
        file: [u8; 256],
    }

    /// A kill the BPF side finishes when the process enters the kernel again. The key is the process id, repeated in
    /// `tgid`.
    struct DeferredSignal: 40 {
        process_start_ns: u64,
        expires_ns: u64,
        state: u64,
        result: i32,
        policy_id: u32,
        tgid: u32,
        pad: u32,
    }

    struct ProtectedImageKey: 16 {
        ino: u64,
        dev: u32,
        r#gen: u32,
    }

    struct ProtectedImage: 56 {
        flags: u64,
        unit: [u8; 48],
    }
}

impl WafioEvent {
    /// The event in a ring record: borrowed from the ring, or a copy when an older object wrote the short form.
    #[allow(unsafe_code)]
    pub fn from_record(record: &[u8]) -> Option<Cow<'_, Self>> {
        let start = record.as_ptr().cast::<Self>();
        if record.len() >= size_of::<Self>() && start.is_aligned() {
            // SAFETY: length and alignment are checked, any bytes are a valid event, and the borrow follows the record.
            return Some(Cow::Borrowed(unsafe { &*start }));
        }
        if record.len() < EVENT_SIZE_WITHOUT_TAIL {
            return None;
        }
        let mut event = Self::default();
        let len = record.len().min(size_of::<Self>());
        // SAFETY: `len` fits both sides, the event is a local, and any bytes are a valid event.
        unsafe {
            std::ptr::copy_nonoverlapping(record.as_ptr(), (&raw mut event).cast::<u8>(), len)
        };
        Some(Cow::Owned(event))
    }
}

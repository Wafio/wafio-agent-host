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
        pad: u32,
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

    /// A kill the BPF side finishes when the process enters the kernel again; the key is the thread id.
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

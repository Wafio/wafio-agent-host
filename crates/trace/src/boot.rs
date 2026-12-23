//! What ties the records of the kernel to this boot.

use std::{fs, time::SystemTime};

use rustix::time::{ClockId, clock_gettime};
use wafio_host_model::Timestamp;

/// Read once, at the start.
pub(crate) struct Boot {
    /// Wall clock minus monotonic clock.
    pub(crate) offset_ns: i64,
    /// Starts every event id: the id of the boot, so that ids stay apart across restarts of the agent.
    pub(crate) id_prefix: Box<str>,
}

impl Boot {
    pub(crate) fn read() -> Self {
        let monotonic = clock_gettime(ClockId::Monotonic);
        let seconds = monotonic.tv_sec.saturating_mul(1_000_000_000);
        let monotonic = seconds.saturating_add(monotonic.tv_nsec);
        let wall = Timestamp::from(SystemTime::now()).unix_nanos();
        let id = fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap_or_default();
        let id_prefix = match id.trim() {
            "" => format!("start-{wall}").into(),
            id => id.into(),
        };
        Self {
            offset_ns: wall.saturating_sub(monotonic),
            id_prefix,
        }
    }
}

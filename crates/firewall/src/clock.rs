//! The two clocks: the maps hold monotonic nanoseconds, the reports wall time.

use std::time::{Duration, SystemTime};

use rustix::time::{ClockId, clock_gettime};
use wafio_host_model::Timestamp;

const NANOS_PER_SECOND: u64 = 1_000_000_000;

/// Both clocks read together.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Now {
    pub wall: Timestamp,
    /// What `bpf_ktime_get_ns` says.
    pub ktime: u64,
}

impl Now {
    pub fn read() -> Self {
        let monotonic = clock_gettime(ClockId::Monotonic);
        let seconds = u64::try_from(monotonic.tv_sec).unwrap_or_default();
        let nanos = u64::try_from(monotonic.tv_nsec).unwrap_or_default();
        Self {
            wall: SystemTime::now().into(),
            ktime: seconds.saturating_mul(NANOS_PER_SECOND) + nanos,
        }
    }

    /// The `expires_ns` of a map value: 0 is permanent, so a deadline never becomes 0.
    pub fn expires_ns(&self, deadline: Option<Timestamp>) -> u64 {
        deadline.map_or(0, |at| {
            let left = at.saturating_since(self.wall).as_nanos();
            let left = u64::try_from(left).unwrap_or(u64::MAX);
            self.ktime.saturating_add(left).max(1)
        })
    }

    pub fn wall_of(&self, ktime: u64) -> Timestamp {
        let nanos = i128::from(self.wall.unix_nanos()) + i128::from(ktime) - i128::from(self.ktime);
        let nanos = nanos.clamp(i128::from(i64::MIN), i128::from(i64::MAX));
        Timestamp::from_unix_nanos(nanos as i64)
    }

    pub fn deadline_of(&self, expires_ns: u64) -> Option<Timestamp> {
        (expires_ns != 0).then(|| self.wall_of(expires_ns))
    }

    pub fn expired(&self, expires_ns: u64) -> bool {
        expires_ns != 0 && expires_ns <= self.ktime
    }

    /// The deadline `ttl_ms` from now; `None` for 0, which is permanent.
    pub fn after_ms(&self, ttl_ms: i64) -> Option<Timestamp> {
        let ttl = u64::try_from(ttl_ms).ok().filter(|&ttl| ttl > 0)?;
        self.wall.checked_add(Duration::from_millis(ttl))
    }
}

/// The listings carry no fraction of a second.
pub(crate) fn whole_seconds(at: Timestamp) -> Timestamp {
    let nanos = at.unix_nanos();
    Timestamp::from_unix_nanos(nanos - nanos.rem_euclid(NANOS_PER_SECOND as i64))
}

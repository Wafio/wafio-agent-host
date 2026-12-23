//! The monotonic clock of the kernel, which event times and map deadlines use.

use rustix::time::{ClockId, clock_gettime};

pub(crate) const NS_PER_SECOND: u64 = 1_000_000_000;

pub(crate) fn monotonic_ns() -> u64 {
    let now = clock_gettime(ClockId::Monotonic);
    let part = |value: i64| u64::try_from(value).unwrap_or_default();
    part(now.tv_sec) * NS_PER_SECOND + part(now.tv_nsec)
}

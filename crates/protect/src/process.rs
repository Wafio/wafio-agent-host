//! A process as the callers name it.

/// The unit of the start time in `/proc/<pid>/stat` and in the kernel set: 10 ms, fixed by the Linux ABI.
const NS_PER_TICK: u64 = 10_000_000;

/// The start time tells a process from a later one with the same id.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProcessRef<'a> {
    pub pid: u32,
    /// Since boot; 0 when unknown.
    pub start_ns: u64,
    /// Decides when /proc no longer says what the process runs.
    pub comm: &'a str,
}

/// Why a process may not be killed. Reads as a reason in the log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Protection {
    pub reason: String,
}

/// What [`ProtectedSet::glance`](crate::ProtectedSet::glance) can tell of a process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Glance {
    Protected(Protection),
    Unprotected,
    /// It runs a file by a protected name or path; only [`ProtectedSet::protects`](crate::ProtectedSet::protects) can
    /// tell whether that is the host's own.
    Candidate,
}

/// A start time in the clock ticks that /proc and the kernel set use.
pub fn start_ticks(start_ns: u64) -> u64 {
    start_ns / NS_PER_TICK
}

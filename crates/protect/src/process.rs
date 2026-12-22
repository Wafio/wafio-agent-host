//! A process as the callers name it.

#![allow(
    unused_variables,
    dead_code,
    reason = "stub: remove with the first real body"
)]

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

/// A start time in the clock ticks that /proc and the kernel set use.
pub fn start_ticks(start_ns: u64) -> u64 {
    todo!()
}

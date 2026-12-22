//! Kills through a pidfd, so a reused process id is never hit.

#![allow(
    unused_variables,
    dead_code,
    reason = "stub: remove with the first real body"
)]

use wafio_host_protect::ProcessRef;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KillOutcome {
    /// The kernel took the signal for the process that was checked.
    Accepted,
    /// The process ended before the signal.
    Exited,
    /// The process could not be checked, so nothing was sent. The kernel may still do it by the exact start time.
    Unverified(String),
    Failed(String),
}

pub trait Signals: Send + Sync {
    /// The caller has checked that the process is not protected.
    fn kill(&self, process: ProcessRef<'_>) -> KillOutcome;

    /// The kernel can hold a process by a descriptor; without it every kill is `Unverified`.
    fn supported(&self) -> bool;
}

/// Opens the pidfd, compares the start time, then signals.
pub struct PidfdSignals {
    supported: bool,
}

impl PidfdSignals {
    /// Tries the calls once on the agent itself.
    pub fn detect() -> Self {
        todo!()
    }
}

impl Signals for PidfdSignals {
    fn kill(&self, process: ProcessRef<'_>) -> KillOutcome {
        todo!()
    }

    fn supported(&self) -> bool {
        self.supported
    }
}

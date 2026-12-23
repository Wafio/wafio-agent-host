//! Kills through a pidfd, so a reused process id is never hit.

use std::fs;
use std::os::fd::OwnedFd;

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::Errno;
use rustix::process::{
    Pid, PidfdFlags, Signal, getpid, pidfd_open, pidfd_send_signal, test_kill_process,
};
use wafio_host_protect::{ProcessRef, start_ticks};

/// The place of `starttime` in `/proc/<pid>/stat`, counted from the field after the name.
const START_TIME_FIELD: usize = 19;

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
        // The default action of SIGURG is to ignore it.
        let supported = pidfd_open(getpid(), PidfdFlags::empty())
            .and_then(|own| pidfd_send_signal(own, Signal::URG))
            .is_ok();
        Self { supported }
    }
}

impl Signals for PidfdSignals {
    fn kill(&self, process: ProcessRef<'_>) -> KillOutcome {
        if !self.supported {
            return KillOutcome::Unverified("the kernel has no pidfd signals".into());
        }
        if process.start_ns == 0 {
            return KillOutcome::Unverified("event has no process start time".into());
        }
        let Some(pid) = i32::try_from(process.pid).ok().and_then(Pid::from_raw) else {
            return KillOutcome::Unverified("event has no process id".into());
        };
        // Holds whatever has the id now; the start time read below says whether that is the process of the event.
        let held = match pidfd_open(pid, PidfdFlags::empty()) {
            Ok(held) => held,
            Err(Errno::SRCH) => return KillOutcome::Exited,
            Err(error) => return KillOutcome::Unverified(format!("pidfd_open: {error}")),
        };
        let stat = match fs::read(format!("/proc/{}/stat", process.pid)) {
            Ok(stat) => stat,
            Err(_) if test_kill_process(pid) == Err(Errno::SRCH) => return KillOutcome::Exited,
            Err(error) => return KillOutcome::Unverified(format!("read stat: {error}")),
        };
        match stat_start_ticks(&stat) {
            Some(ticks) if ticks == start_ticks(process.start_ns) => {}
            // The stat may be that of a later process with the id.
            Some(_) if ended(&held) => return KillOutcome::Exited,
            Some(_) => {
                return KillOutcome::Unverified(
                    "process start time mismatch (pid reused or process exited)".into(),
                );
            }
            None => return KillOutcome::Unverified("read stat: no start time".into()),
        }
        match pidfd_send_signal(held, Signal::KILL) {
            Ok(()) => KillOutcome::Accepted,
            Err(Errno::SRCH) => KillOutcome::Exited,
            Err(error) => KillOutcome::Failed(format!("pidfd_send_signal: {error}")),
        }
    }

    fn supported(&self) -> bool {
        self.supported
    }
}

/// A pidfd reads as ready once its process has ended.
fn ended(held: &OwnedFd) -> bool {
    let mut fds = [PollFd::new(held, PollFlags::IN)];
    matches!(poll(&mut fds, Some(&Timespec::default())), Ok(1))
}

/// The name before the fields may hold spaces and parentheses, so they are counted from the last `)`.
fn stat_start_ticks(stat: &[u8]) -> Option<u64> {
    let after_name = stat.iter().rposition(|&byte| byte == b')')? + 1;
    std::str::from_utf8(stat.get(after_name..)?)
        .ok()?
        .split_ascii_whitespace()
        .nth(START_TIME_FIELD)?
        .parse()
        .ok()
}

#[cfg(test)]
mod tests;

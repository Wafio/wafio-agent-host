//! Arms the exit probes that tell whether an open worked, and those that read a path again.

use tracing::{info, warn};
use wafio_host_bpf::{RuntimeMaps, TraceAttachReport, abi::TraceOpenCtl};

#[cfg(test)]
mod tests;

/// The other calls whose event waits for its exit when the path was unreadable at entry.
const LATE_CALLS: [&str; 13] = [
    "execve",
    "execveat",
    "unlinkat",
    "unlink",
    "renameat2",
    "renameat",
    "rename",
    "fchmodat",
    "fchmodat2",
    "chmod",
    "fchownat",
    "chown",
    "lchown",
];
/// Finishes the event of an exec that worked.
const EXEC_DONE: &str = "sched_process_exec_late";

/// Every attached entry probe of those calls has its exit probe, and at least one is attached.
fn late_ready(attached: &[String]) -> bool {
    let has = |probe: String| attached.contains(&probe);
    let mut entered = LATE_CALLS
        .iter()
        .filter(|call| has(format!("sys_enter_{call}")))
        .peekable();
    entered.peek().is_some()
        && entered.all(|call| has(format!("sys_exit_{call}")))
        && attached.iter().any(|probe| probe == EXEC_DONE)
}

/// Tells the kernel to hold each open for its result, and a call with an unreadable path until its end. Says whether it
/// holds opens. It may only where the exit probe of every attached entry probe runs: a call would wait for ever without
/// one.
pub(crate) fn arm(maps: &mut RuntimeMaps, attach: &TraceAttachReport) -> bool {
    let Some(control) = &mut maps.open_ctl else {
        info!(
            "[trace] open results unavailable: trace object predates them; open events carry no result"
        );
        return false;
    };
    let ctl = TraceOpenCtl {
        defer: u32::from(attach.open_results),
        late: u32::from(late_ready(&attach.attached)),
    };
    if ctl.defer == 0 {
        info!(
            "[trace] open results off: an open exit probe is not attached; open events carry no result"
        );
    }
    if ctl.late == 0 {
        info!(
            "[trace] late paths off: an exit probe is not attached; an exec, unlink, rename, chmod or chown whose path is unreadable at entry is recorded without it"
        );
    }
    if ctl.defer == 0 && ctl.late == 0 {
        return false;
    }
    if let Err(error) = control.insert(&0, &ctl) {
        warn!("[trace] open results off: arming the kernel failed: {error}");
        return false;
    }
    ctl.defer == 1
}

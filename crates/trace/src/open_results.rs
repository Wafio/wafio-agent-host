//! Arms the exit probes that tell whether an open worked.

use tracing::{info, warn};
use wafio_host_bpf::{RuntimeMaps, abi::TraceOpenCtl};

#[cfg(test)]
mod tests;

/// Tells the kernel to hold each open for its result, and says whether it does. It may only where the exit probe of
/// every attached open probe runs: an open would wait for ever without one.
pub(crate) fn arm(maps: &mut RuntimeMaps, exit_probes: bool) -> bool {
    let Some(control) = &mut maps.open_ctl else {
        info!(
            "[trace] open results unavailable: trace object predates them; open events carry no result"
        );
        return false;
    };
    if !exit_probes {
        info!(
            "[trace] open results off: an open exit probe is not attached; open events carry no result"
        );
        return false;
    }
    if let Err(error) = control.insert(&0, &TraceOpenCtl { defer: 1, late: 0 }) {
        warn!("[trace] open results off: arming the kernel failed: {error}");
        return false;
    }
    true
}

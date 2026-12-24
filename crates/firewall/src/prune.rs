//! Frees the detection state of sources that have gone quiet, so that the tables keep room for new ones.

use std::ops::ControlFlow;

use wafio_host_bpf::{
    FirewallMaps, Map, MapError,
    abi::{IpKey, PortScanState, RateState, SynState},
};

#[cfg(test)]
mod tests;

/// What one tick removes from each table at most.
const BATCH: usize = 4096;
/// And how many entries it looks at. The next tick goes on behind them.
const VISITS: usize = 65536;
const DEFAULT_RATE_WINDOW_NS: u64 = 1_000_000_000;
const DEFAULT_SCAN_WINDOW_NS: u64 = 10_000_000_000;

/// How far the last tick got in each table.
#[derive(Debug, Default)]
pub(crate) struct Cursors {
    rate: usize,
    syn: usize,
    scan: usize,
}

/// Removes the sources whose window started more than two windows ago. A removal can race the first packet after a
/// quiet time and restart its count, which the full counters of the tables make visible. A table that fails does not
/// keep the others from being pruned.
pub(crate) fn prune(
    maps: &mut FirewallMaps,
    cursors: &mut Cursors,
    ktime: u64,
) -> Result<(), MapError> {
    let window = |ns: u64, otherwise: u64| if ns == 0 { otherwise } else { ns };
    let rate = maps.rate_config.get(&0)?.unwrap_or_default();
    let rate = window(rate.window_ns, DEFAULT_RATE_WINDOW_NS);
    let scan = maps.port_scan_config.get(&0)?.unwrap_or_default();
    let scan = window(scan.window_ns, DEFAULT_SCAN_WINDOW_NS);

    let start = |state: &RateState| state.window_start_ns;
    let rates = idle(
        maps.rate_state.as_mut(),
        &mut cursors.rate,
        start,
        rate,
        ktime,
    );
    let start = |state: &SynState| state.window_start_ns;
    let syns = idle(
        maps.syn_state.as_mut(),
        &mut cursors.syn,
        start,
        rate,
        ktime,
    );
    let start = |state: &PortScanState| state.window_start_ns;
    let scans = idle(
        maps.port_scan.as_mut(),
        &mut cursors.scan,
        start,
        scan,
        ktime,
    );
    rates.and(syns).and(scans)
}

// shortcut: the walk reads again what earlier ticks judged, since `Map` cannot start in the middle; give it a
// resumable walk if a large table shows in the CPU time of the job.
fn idle<V>(
    map: &mut dyn Map<IpKey, V>,
    cursor: &mut usize,
    start: impl Fn(&V) -> u64,
    window: u64,
    ktime: u64,
) -> Result<(), MapError> {
    let (mut seen, mut quiet, mut stopped) = (0, Vec::new(), false);
    let end = cursor.saturating_add(VISITS);
    map.walk_until(&mut |key, value| {
        seen += 1;
        if seen > *cursor {
            let started = start(value);
            if ktime >= started && ktime - started > window.saturating_mul(2) {
                quiet.push(*key);
            }
        }
        stopped = seen >= end || quiet.len() >= BATCH;
        if stopped {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    })?;
    // What is removed moves the entries behind it forward.
    *cursor = if stopped { seen - quiet.len() } else { 0 };
    for key in quiet {
        map.remove(&key)?;
    }
    Ok(())
}

//! Frees the detection state of sources that have gone quiet, so that the tables keep room for new ones.

use wafio_host_bpf::{
    FirewallMaps, Map, MapError,
    abi::{IpKey, PortScanState, RateState, SynState},
};

#[cfg(test)]
mod tests;

/// What one tick removes at most.
const BATCH: usize = 4096;
/// The rate, SYN and port scan states, one a tick: a flood of sources does not make every tick walk all three.
pub(crate) const TABLES: u64 = 3;
const DEFAULT_RATE_WINDOW_NS: u64 = 1_000_000_000;
const DEFAULT_SCAN_WINDOW_NS: u64 = 10_000_000_000;

/// Removes from one table the sources whose window started more than two windows ago; `tick` picks the table. A
/// removal can race the first packet after a quiet time and restart its count, which the full counters of the tables
/// make visible.
// shortcut: a tick still visits every entry of its table. A walk with a budget and a cursor in the map trait bounds it.
pub(crate) fn prune(maps: &mut FirewallMaps, ktime: u64, tick: u64) -> Result<(), MapError> {
    let window = |ns: u64, otherwise: u64| if ns == 0 { otherwise } else { ns };
    let table = tick % TABLES;
    if table == 2 {
        let scan = maps.port_scan_config.get(&0)?.unwrap_or_default();
        let scan = window(scan.window_ns, DEFAULT_SCAN_WINDOW_NS);
        let start = |state: &PortScanState| state.window_start_ns;
        return idle(maps.port_scan.as_mut(), start, scan, ktime);
    }
    let rate = maps.rate_config.get(&0)?.unwrap_or_default();
    let rate = window(rate.window_ns, DEFAULT_RATE_WINDOW_NS);
    if table == 0 {
        let start = |state: &RateState| state.window_start_ns;
        idle(maps.rate_state.as_mut(), start, rate, ktime)
    } else {
        let start = |state: &SynState| state.window_start_ns;
        idle(maps.syn_state.as_mut(), start, rate, ktime)
    }
}

fn idle<V>(
    map: &mut dyn Map<IpKey, V>,
    start: impl Fn(&V) -> u64,
    window: u64,
    ktime: u64,
) -> Result<(), MapError> {
    let mut quiet = Vec::new();
    map.for_each(&mut |key, value| {
        let started = start(value);
        let old = ktime >= started && ktime - started > window.saturating_mul(2);
        if old && quiet.len() < BATCH {
            quiet.push(*key);
        }
    })?;
    for key in quiet {
        map.remove(&key)?;
    }
    Ok(())
}

//! Counts the entries of the maps and notes the full ones.

use wafio_host_bpf::{
    FirewallMaps, Map, MapSizes, MemorySource, ScaleSource,
    abi::{STATE_FULL_PORT_SCAN, STATE_FULL_RATE, STATE_FULL_SYN},
};
use wafio_host_model::{FullNote, FullTracker, MapCapacity, MapSizing, Timestamp};

use crate::{clock::Now, listing::is_fresh};

#[cfg(test)]
mod tests;

/// Each CPU holds up to 128 free nodes of an LRU map back, so eviction starts before the map is full.
const LRU_FREE_PER_CPU: u64 = 128;

/// How a sized map says that it is full.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Signal {
    /// The open flows need the whole table, so the LRU evicts flows that are still live.
    FreshFlows,
    /// The slot of `wafio_state_full` that counts the refused inserts.
    Refused(u32),
    /// The jail counts its own refusals.
    Jail,
    /// An LRU cache fills up and evicts by design, and its entries carry no age.
    Cache,
}

/// The sized firewall maps.
const MAPS: [(&str, Signal); 8] = [
    ("wafio_conntrack", Signal::FreshFlows),
    ("wafio_conntrack_in", Signal::FreshFlows),
    ("wafio_syn_state", Signal::Refused(STATE_FULL_SYN)),
    ("wafio_rate_state", Signal::Refused(STATE_FULL_RATE)),
    ("wafio_portscan", Signal::Refused(STATE_FULL_PORT_SCAN)),
    ("wafio_bandwidth", Signal::Cache),
    ("wafio_geoip", Signal::Cache),
    ("wafio_jail", Signal::Jail),
];

/// The result of the last sample and what was full before.
#[derive(Default)]
pub(crate) struct Usage {
    tracker: FullTracker,
    sample: Vec<MapCapacity>,
    sampled_at: Option<Timestamp>,
}

fn count<K, V>(map: &dyn Map<K, V>, keep: impl Fn(&K, &V) -> bool) -> Option<u64> {
    let mut entries = 0;
    map.for_each(&mut |key, value| entries += u64::from(keep(key, value)))
        .ok()?;
    Some(entries)
}

fn entries(maps: &FirewallMaps, name: &str, now: Now) -> Option<u64> {
    match name {
        "wafio_conntrack" => count(maps.conntrack.as_ref(), |key, value| {
            is_fresh(key.proto, value.last_seen_ns, now.ktime)
        }),
        "wafio_conntrack_in" => count(maps.conntrack_in.as_ref()?.as_ref(), |key, value| {
            is_fresh(key.proto, value.last_seen_ns, now.ktime)
        }),
        "wafio_syn_state" => count(maps.syn_state.as_ref(), |_, _| true),
        "wafio_rate_state" => count(maps.rate_state.as_ref(), |_, _| true),
        "wafio_portscan" => count(maps.port_scan.as_ref(), |_, _| true),
        "wafio_bandwidth" => count(maps.bandwidth.as_ref(), |_, _| true),
        "wafio_geoip" => count(maps.geoip.as_ref(), |_, _| true),
        "wafio_jail" => count(maps.jail.as_ref(), |_, _| true),
        _ => None,
    }
}

fn capacity(maps: &FirewallMaps, name: &str) -> u32 {
    match name {
        "wafio_conntrack" => maps.conntrack.capacity(),
        "wafio_conntrack_in" => maps.conntrack_in.as_ref().map_or(0, |map| map.capacity()),
        "wafio_syn_state" => maps.syn_state.capacity(),
        "wafio_rate_state" => maps.rate_state.capacity(),
        "wafio_portscan" => maps.port_scan.capacity(),
        "wafio_bandwidth" => maps.bandwidth.capacity(),
        "wafio_geoip" => maps.geoip.capacity(),
        "wafio_jail" => maps.jail.capacity(),
        _ => 0,
    }
}

fn refused(maps: &FirewallMaps, slot: u32) -> Option<u64> {
    let per_cpu = maps.state_full.as_ref()?.get(&slot).ok().flatten()?;
    Some(per_cpu.0.iter().sum())
}

/// The sized firewall maps with their sizes, no counts yet.
fn unsampled(maps: &FirewallMaps, sizes: &MapSizes) -> Vec<(MapCapacity, Signal)> {
    MAPS.iter()
        .filter_map(|&(name, signal)| {
            let sized = sizes.maps.iter().find(|map| map.name == name)?;
            let row = MapCapacity {
                name: sized.name,
                max_entries: capacity(maps, name),
                default_max_entries: sized.default_max_entries,
                ..MapCapacity::default()
            };
            Some((row, signal))
        })
        .collect()
}

/// The words of the status and the log for where a size came from.
fn source(sizes: &MapSizes) -> &'static str {
    match sizes.source {
        ScaleSource::Auto => "auto",
        ScaleSource::Forced => "forced",
    }
}

impl Usage {
    /// Counts every sized map, and warns when one becomes full, at most once in ten minutes for each.
    pub fn sample(&mut self, maps: &FirewallMaps, sizes: &MapSizes, jail_refused: u64, now: Now) {
        let rows = unsampled(maps, sizes);
        if rows.is_empty() {
            return;
        }
        let mut sample = Vec::with_capacity(rows.len());
        for (mut row, signal) in rows {
            row.entries = entries(maps, row.name, now);
            let note = match signal {
                Signal::FreshFlows => {
                    let margin = LRU_FREE_PER_CPU * u64::from(sizes.possible_cpus.max(1));
                    let full = row
                        .entries
                        .is_some_and(|live| live + margin >= u64::from(row.max_entries));
                    Some(self.tracker.note(row.name, now.wall, full))
                }
                Signal::Refused(slot) => refused(maps, slot).map(|count| {
                    row.full_count = Some(count);
                    self.tracker.note_refused(row.name, now.wall, count)
                }),
                Signal::Jail => {
                    row.full_count = Some(jail_refused);
                    Some(self.tracker.note_refused(row.name, now.wall, jail_refused))
                }
                Signal::Cache => None,
            };
            if let Some(FullNote { last_full, warn }) = note {
                row.last_full_at = last_full;
                if warn {
                    warn_full(&row, sizes);
                }
            }
            sample.push(row);
        }
        self.sample = sample;
        self.sampled_at = Some(now.wall);
    }

    /// The sizes, with the counts of the last sample; `None` when the maps were not sized.
    pub fn sizing(&self, maps: &FirewallMaps, sizes: &MapSizes) -> Option<MapSizing> {
        let sized = unsampled(maps, sizes);
        if sized.is_empty() {
            return None;
        }
        let rows = if self.sampled_at.is_some() {
            self.sample.clone()
        } else {
            sized.into_iter().map(|(row, _)| row).collect()
        };
        Some(MapSizing {
            scale: sizes.scale,
            source: source(sizes),
            memory_bytes: sizes.memory.bytes,
            memory_source: match sizes.memory.source {
                MemorySource::Meminfo => "meminfo",
                MemorySource::Cgroup => "cgroup",
                MemorySource::Unknown => "unknown",
            },
            sampled_at: self.sampled_at,
            maps: rows,
        })
    }
}

fn warn_full(row: &MapCapacity, sizes: &MapSizes) {
    // Three significant digits.
    let scale: f64 = format!("{:.2e}", sizes.scale)
        .parse()
        .unwrap_or(sizes.scale);
    tracing::warn!(
        "WARN: eBPF map {} is full ({} entries). Map scale {scale} ({}): raise WAFIO_EBPF_MAP_SCALE (at most 1) or look for \
         a flood",
        row.name,
        row.max_entries,
        source(sizes)
    );
}

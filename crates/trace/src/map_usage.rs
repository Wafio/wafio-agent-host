//! Counts the entries of the trace maps and notes the full ones.

use tracing::warn;
use wafio_host_bpf::{MapSizes, MemorySource, RuntimeMaps, ScaleSource, abi::OPEN_NO_FULL};
use wafio_host_model::{FullTracker, MapCapacity, MapSizing, Timestamp};

use crate::counters::sum;

#[cfg(test)]
mod tests;

const PENDING: &str = "trace_open_pending";
const EVENTS: &str = "trace_events";
/// The bytes of the ring where the sizes do not name it.
const RING_BYTES: u32 = 16 << 20;

/// The size of the ring of events, in bytes.
pub(crate) fn ring_bytes(sizes: &MapSizes) -> u32 {
    sizes.max_entries(EVENTS).unwrap_or(RING_BYTES)
}

/// The result of the last sample and what was full before.
#[derive(Default)]
pub(crate) struct Usage {
    tracker: FullTracker,
    sample: Vec<MapCapacity>,
    sampled_at: Option<Timestamp>,
}

fn row(sizes: &MapSizes, name: &str, max_entries: u32) -> Option<MapCapacity> {
    let sized = sizes.maps.iter().find(|map| map.name == name)?;
    Some(MapCapacity {
        name: sized.name,
        max_entries,
        default_max_entries: sized.default_max_entries,
        ..MapCapacity::default()
    })
}

/// The sized trace maps, without counts.
fn pending_row(maps: &RuntimeMaps, sizes: &MapSizes) -> Option<MapCapacity> {
    let pending = maps.open_pending.as_ref()?;
    row(sizes, PENDING, pending.capacity())
}

fn events_row(sizes: &MapSizes) -> Option<MapCapacity> {
    row(sizes, EVENTS, ring_bytes(sizes))
}

fn entries(maps: &RuntimeMaps) -> Option<u64> {
    let mut entries = 0;
    let pending = maps.open_pending.as_ref()?;
    pending.for_each(&mut |_, ()| entries += 1).ok()?;
    Some(entries)
}

impl Usage {
    /// Counts the maps, and warns when one becomes full, at most once in ten minutes for each. The ring has no count of
    /// its entries: it was full when the kernel could not place an event in it.
    pub(crate) fn sample(&mut self, maps: &RuntimeMaps, sizes: &MapSizes, now: Timestamp) {
        let pending = pending_row(maps, sizes).map(|mut row| {
            row.entries = entries(maps);
            let stats = maps.open_stats.as_deref();
            let refused = stats.map_or(Some(0), |stats| sum(stats, OPEN_NO_FULL));
            (row, refused)
        });
        let events = events_row(sizes).map(|row| (row, sum(maps.dropped.as_ref(), 0)));
        // An unread count is left out: noted as 0, the next read would say the map had been full.
        let mut sample = Vec::with_capacity(2);
        for (mut row, refused) in pending.into_iter().chain(events) {
            if let Some(refused) = refused {
                row.full_count = Some(refused);
                let note = self.tracker.note_refused(row.name, now, refused);
                row.last_full_at = note.last_full;
                if note.warn {
                    warn_full(&row, sizes);
                }
            }
            sample.push(row);
        }
        if !sample.is_empty() {
            self.sample = sample;
            self.sampled_at = Some(now);
        }
    }

    /// The sizes, with the counts of the last sample; `None` when the maps were not sized.
    pub(crate) fn sizing(&self, maps: &RuntimeMaps, sizes: &MapSizes) -> Option<MapSizing> {
        if sizes.maps.is_empty() {
            return None;
        }
        let rows = if self.sampled_at.is_some() {
            self.sample.clone()
        } else {
            let unsampled = [pending_row(maps, sizes), events_row(sizes)];
            unsampled.into_iter().flatten().collect()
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

fn source(sizes: &MapSizes) -> &'static str {
    match sizes.source {
        ScaleSource::Auto => "auto",
        ScaleSource::Forced => "forced",
    }
}

fn warn_full(row: &MapCapacity, sizes: &MapSizes) {
    // Three significant digits.
    let scale: f64 = format!("{:.2e}", sizes.scale)
        .parse()
        .unwrap_or(sizes.scale);
    warn!(
        "[trace] WARN: eBPF map {} is full ({} entries). Map scale {scale} ({}): raise WAFIO_EBPF_MAP_SCALE (at most 1) or look for \
         a flood",
        row.name,
        row.max_entries,
        source(sizes)
    );
}

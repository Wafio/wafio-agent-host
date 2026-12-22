//! How large the BPF maps of the agent are and how full they run, as both status reports show it.

use std::{collections::HashMap, time::Duration};

use serde::Serialize;

use crate::{Timestamp, wire};

/// How long a map counts as full after it last was, and the time between two warnings about it.
const FULL_WINDOW: Duration = Duration::from_secs(600);

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct MapSizing {
    pub scale: f64,
    /// `auto` or `forced`.
    pub source: &'static str,
    #[serde(skip_serializing_if = "wire::is_empty")]
    pub memory_bytes: u64,
    /// `meminfo`, `cgroup` or `unknown`.
    pub memory_source: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sampled_at: Option<Timestamp>,
    pub maps: Vec<MapCapacity>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct MapCapacity {
    pub name: &'static str,
    pub max_entries: u32,
    pub default_max_entries: u32,
    /// Absent for a ring and before the first sample.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entries: Option<u64>,
    /// Inserts the map refused since start; absent for an LRU map, which evicts instead.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub full_count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_full_at: Option<Timestamp>,
}

impl MapSizing {
    /// The coverage warning for the maps that were full in the last ten minutes.
    pub fn full_warning(&self, now: Timestamp) -> Option<String> {
        let recent = |at: Timestamp| now.saturating_since(at) < FULL_WINDOW;
        let full: Vec<&str> = self
            .maps
            .iter()
            .filter(|map| map.last_full_at.is_some_and(recent))
            .map(|map| map.name)
            .collect();
        (!full.is_empty()).then(|| {
            format!(
                "eBPF maps full in the last 10 minutes: {}. Map scale {} ({}): raise WAFIO_EBPF_MAP_SCALE (at most 1) \
                 or look for a flood.",
                full.join(", "),
                three_digits(self.scale),
                self.source
            )
        })
    }
}

/// Remembers when each map was last full and spaces the warnings about it.
#[derive(Clone, Debug, Default)]
pub struct FullTracker {
    maps: HashMap<&'static str, FullState>,
}

#[derive(Clone, Copy, Debug, Default)]
struct FullState {
    refused: u64,
    last_full: Option<Timestamp>,
    last_warning: Option<Timestamp>,
}

/// What one sample of a map says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FullNote {
    pub last_full: Option<Timestamp>,
    /// The caller logs a warning now.
    pub warn: bool,
}

impl FullTracker {
    pub fn note(&mut self, map: &'static str, now: Timestamp, full: bool) -> FullNote {
        let state = self.maps.entry(map).or_default();
        let mut warn = false;
        if full {
            state.last_full = Some(now);
            warn = state
                .last_warning
                .is_none_or(|at| now.saturating_since(at) >= FULL_WINDOW);
            if warn {
                state.last_warning = Some(now);
            }
        }
        FullNote {
            last_full: state.last_full,
            warn,
        }
    }

    /// For a map that counts the inserts it refused: it was full when the counter grew.
    pub fn note_refused(&mut self, map: &'static str, now: Timestamp, refused: u64) -> FullNote {
        let state = self.maps.entry(map).or_default();
        let grew = refused > state.refused;
        state.refused = refused;
        self.note(map, now, grew)
    }
}

/// Three significant digits without trailing zeros.
fn three_digits(value: f64) -> String {
    let rounded = format!("{value:.2e}").parse().unwrap_or(value);
    f64::to_string(&rounded)
}

#[cfg(test)]
mod tests;

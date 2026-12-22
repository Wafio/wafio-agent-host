//! How large the BPF maps of the agent are and how full they run, as both status reports show it.

#![allow(
    unused_variables,
    dead_code,
    reason = "stub: remove with the first real body"
)]

use std::collections::HashMap;

use serde::Serialize;

use crate::{Timestamp, wire};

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
        todo!()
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
        todo!()
    }

    /// For a map that counts the inserts it refused: it was full when the counter grew.
    pub fn note_refused(&mut self, map: &'static str, now: Timestamp, refused: u64) -> FullNote {
        todo!()
    }
}

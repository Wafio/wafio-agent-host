//! One formula sizes the preallocated maps from the host's memory, never above the size the object declares.

#![allow(
    unused_variables,
    dead_code,
    reason = "stub: remove with the first real body"
)]

use std::{path::Path, str::FromStr};

use crate::SizingError;

/// The operator's setting: `auto`, or a fixed share of the declared sizes.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum MapScale {
    Auto,
    Share(f64),
}

impl FromStr for MapScale {
    type Err = SizingError;

    fn from_str(setting: &str) -> Result<Self, Self::Err> {
        todo!()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemorySource {
    Meminfo,
    Cgroup,
    Unknown,
}

/// The memory the maps are sized from: the host's, or the cgroup limit when that is lower.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostMemory {
    pub bytes: u64,
    pub source: MemorySource,
}

impl HostMemory {
    /// `root` is `/` outside tests.
    pub fn read(root: &Path) -> Self {
        todo!()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScaleSource {
    Auto,
    Forced,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SizedMap {
    pub name: &'static str,
    pub max_entries: u32,
    /// The size the object declares.
    pub default_max_entries: u32,
}

#[derive(Clone, Debug, PartialEq)]
pub struct MapSizes {
    pub scale: f64,
    pub source: ScaleSource,
    pub memory: HostMemory,
    pub possible_cpus: u32,
    pub maps: Vec<SizedMap>,
    /// Set when the scale is automatic and the host's memory could not be read: the maps keep the sizes the objects
    /// declare.
    pub warning: Option<String>,
}

impl MapSizes {
    pub fn resolve(
        scale: MapScale,
        memory: HostMemory,
        possible_cpus: u32,
    ) -> Result<Self, SizingError> {
        todo!()
    }

    pub fn max_entries(&self, map: &str) -> Option<u32> {
        todo!()
    }

    /// Kernel memory the sized maps take.
    pub fn estimated_bytes(&self) -> u64 {
        todo!()
    }

    /// Starts with `eBPF map sizing:`, which operators grep.
    pub fn log_line(&self) -> String {
        todo!()
    }
}

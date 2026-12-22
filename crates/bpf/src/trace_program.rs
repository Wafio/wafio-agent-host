//! The trace object and the optional BPF-LSM object: load, attach, detach.

#![allow(
    unused_variables,
    dead_code,
    reason = "stub: remove with the first real body"
)]

use std::{collections::BTreeMap, path::Path};

use aya::Ebpf;

use crate::{
    AttachError, DetachError, LoadError, LsmMaps, MapError, MapSizes, RingReader, TraceMaps,
};

/// Whether a syscall hook may attach as a kprobe on the syscall wrapper instead of the tracepoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KprobeTwins {
    /// On kernels whose syscall tracepoints copy user strings before the program runs (6.19 and later).
    Auto,
    Off,
}

/// A program the kernel rejected and the agent runs without.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DroppedProgram {
    pub name: String,
    pub reason: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LoadReport {
    pub dropped: Vec<DroppedProgram>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TraceAttachReport {
    pub expected: usize,
    pub attached: Vec<String>,
    /// Probe name and the reason it is not attached.
    pub missing: BTreeMap<String, String>,
    /// Those of `attached` that run as a kprobe twin.
    pub kprobes: Vec<String>,
    /// The exit probes of every open syscall run, so an open event can carry its result.
    pub open_results: bool,
    /// The exec and exit programs run, so forked children of a protected process may inherit its entry.
    pub protection_inherited: bool,
}

pub struct TraceProgram {
    trace: Ebpf,
    lsm: Option<Ebpf>,
}

/// The attached programs; they detach when it drops.
#[derive(Default)]
pub struct TraceLinks {
    links: Vec<Box<dyn Send>>,
}

impl TraceProgram {
    pub fn load(
        path: &Path,
        sizes: &MapSizes,
        twins: KprobeTwins,
        pin_dir: &Path,
    ) -> Result<(Self, LoadReport), LoadError> {
        todo!()
    }

    pub fn take_maps(&mut self) -> Result<TraceMaps, MapError> {
        todo!()
    }

    /// The shared ring, and the ring of kill candidates when the object has one.
    pub fn take_rings(&mut self) -> Result<(RingReader, Option<RingReader>), MapError> {
        todo!()
    }

    /// Call from `spawn_blocking`, never from an async task: it loads and attaches every probe.
    pub fn attach(&mut self) -> Result<(TraceLinks, TraceAttachReport), AttachError> {
        todo!()
    }

    /// Loads and attaches the BPF-LSM object on the protected set and the config of the trace object.
    pub fn load_lsm(&mut self, path: &Path) -> Result<LsmMaps, LoadError> {
        todo!()
    }

    pub fn detach(self) -> Result<(), DetachError> {
        todo!()
    }
}

const _: () = {
    const fn sent<T: Send>() {}
    sent::<TraceProgram>();
    sent::<TraceLinks>();
};

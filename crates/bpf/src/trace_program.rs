//! The trace object and the optional BPF-LSM object: load, attach, detach.

pub(crate) mod attach;
mod demand;

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use aya::{Ebpf, maps::Map};

use crate::{
    AttachError, DetachError, LoadError, LsmMaps, MapError, MapSizes, RingReader, TraceMaps,
    fdinfo,
    loader::{self, SharedMaps, TraceObject},
    map::array,
    probes::KprobeSymbols,
};

pub use demand::{DemandReport, TraceDemand};

const EVENTS: &str = "trace_events";
const OPEN_CTL: &str = "trace_open_ctl";
const PRIORITY_EVENTS: &str = "trace_priority_events";
/// An object with all of them routes kill candidates to the second ring.
const PRIORITY_MAPS: [&str; 4] = [
    PRIORITY_EVENTS,
    "trace_priority_rules",
    "trace_priority_ctl",
    "trace_priority_names",
];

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
    /// Shared with the thread that attaches the probes on demand.
    trace: Arc<Mutex<Ebpf>>,
    demand: StopOnDrop,
    lsm: Option<Ebpf>,
    /// The probes to attach as kprobes.
    twins: KprobeSymbols,
    /// What the LSM object shares.
    shared: SharedMaps,
    dropped: Vec<DroppedProgram>,
    has_priority_ring: bool,
    /// The object has the map of the names that are never shed.
    keeps_names: bool,
    pin_dir: PathBuf,
}

/// The probes on demand come off with the program, however it goes.
struct StopOnDrop(TraceDemand);

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.stop();
    }
}

/// The attached programs; they detach when it drops.
#[derive(Default)]
pub struct TraceLinks {
    /// Held for their drop, which detaches.
    _links: Vec<Box<dyn Send>>,
}

impl TraceProgram {
    /// [`load_lsm`](Self::load_lsm) pins maps under `pin_dir`, which must be on a BPF filesystem.
    pub fn load(
        path: &Path,
        sizes: &MapSizes,
        twins: KprobeTwins,
        pin_dir: &Path,
    ) -> Result<(Self, LoadReport), LoadError> {
        let TraceObject {
            object,
            twins,
            shared,
            report,
        } = loader::load_trace(path, sizes, twins)?;
        let has_priority_ring = PRIORITY_MAPS.iter().all(|name| object.map(name).is_some());
        let keeps_names = object.map("trace_keep_names").is_some();
        let open_ctl = match loader::duplicate(&object, path, OPEN_CTL)? {
            Some(data) => {
                let switch = array(OPEN_CTL, Map::Array(data));
                Some(switch.map_err(|error| LoadError::Maps {
                    path: path.to_owned(),
                    reason: error.to_string(),
                    errno: None,
                })?)
            }
            None => None,
        };
        let object = Arc::new(Mutex::new(object));
        let demand = TraceDemand::start(Arc::clone(&object), report.dropped.clone(), open_ctl);
        let program = Self {
            has_priority_ring,
            keeps_names,
            trace: object,
            demand: StopOnDrop(demand),
            lsm: None,
            twins,
            shared,
            dropped: report.dropped.clone(),
            pin_dir: pin_dir.to_owned(),
        };
        Ok((program, report))
    }

    fn object(&self) -> MutexGuard<'_, Ebpf> {
        self.trace.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn take_maps(&mut self) -> Result<TraceMaps, MapError> {
        TraceMaps::take(&mut self.object())
    }

    /// The probes that are attached only while a policy or Kill blocking needs them. They come off when this
    /// `TraceProgram` drops.
    pub fn demand_probes(&self) -> TraceDemand {
        self.demand.0.clone()
    }

    /// The shared ring, and the ring of kill candidates when the object has one.
    pub fn take_rings(&mut self) -> Result<(RingReader, Option<RingReader>), MapError> {
        let events = self.object().take_map(EVENTS);
        let events = RingReader::open(events.ok_or(MapError::Missing(EVENTS))?, EVENTS)?;
        Ok((events, self.take_priority_ring()))
    }

    /// Without it kill candidates share the main ring; the kernel routes none to a ring nobody reads.
    fn take_priority_ring(&mut self) -> Option<RingReader> {
        if !self.has_priority_ring {
            tracing::info!(
                "kill-candidate priority ring absent (trace object predates the priority ring); kill candidates \
                 share the main ring"
            );
            return None;
        }
        let map = self.object().take_map(PRIORITY_EVENTS);
        let ring = map
            .ok_or(MapError::Missing(PRIORITY_EVENTS))
            .and_then(|map| RingReader::open(map, PRIORITY_EVENTS));
        match ring {
            Ok(ring) => {
                let names = self.keeps_names;
                tracing::info!(
                    "kill-candidate priority ring attached (shed exemption names: {names})"
                );
                Some(ring)
            }
            Err(error) => {
                tracing::warn!(
                    "kill-candidate priority ring unavailable: {error} (attach flag left unset: every event stays on \
                     the main ring)"
                );
                None
            }
        }
    }

    /// Call from `spawn_blocking`, never from an async task: it loads and attaches every probe. Until the config map
    /// is written the programs report nothing.
    pub fn attach(&mut self) -> Result<(TraceLinks, TraceAttachReport), AttachError> {
        let (links, report) = attach::probes(&mut self.object(), &self.twins, &self.dropped);
        if report.attached.is_empty() {
            return Err(AttachError::Program {
                program: "tracepoints".to_owned(),
                reason: "no tracepoints could be attached".to_owned(),
                errno: None,
            });
        }
        Ok((links, report))
    }

    /// Loads and attaches the BPF-LSM object on the protected set and the config of the trace object. The pin
    /// directory stays. The LSM programs
    /// detach when this `TraceProgram` drops: keep it until the stop.
    pub fn load_lsm(&mut self, path: &Path) -> Result<LsmMaps, LoadError> {
        let (mut object, mut dropped) = loader::load_lsm(&self.shared, path, &self.pin_dir)?;
        let hooks = attach::lsm(&mut object, &mut dropped);
        if hooks.is_empty() {
            return Err(LoadError::Program {
                program: "wafio_lsm".to_owned(),
                reason: "no LSM program attached".to_owned(),
                errno: None,
            });
        }
        let maps = LsmMaps::take(&mut object, hooks, dropped).map_err(|error| LoadError::Maps {
            path: path.to_owned(),
            reason: error.to_string(),
            errno: None,
        })?;
        self.lsm = Some(object);
        Ok(maps)
    }

    /// Runs of the trace programs that the kernel left out since they were loaded. The events of those runs are lost.
    pub fn skipped_runs(&self) -> u64 {
        fdinfo::skipped_runs()
    }

    /// The LSM programs go first: they read maps of the trace object. The probes detach with their [`TraceLinks`].
    pub fn detach(self) -> Result<(), DetachError> {
        drop(self.lsm);
        drop(self.demand);
        drop(self.trace);
        Ok(())
    }
}

const _: () = {
    const fn sent<T: Send>() {}
    sent::<TraceProgram>();
    sent::<TraceLinks>();
};

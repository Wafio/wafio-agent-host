#![allow(
    unused_variables,
    dead_code,
    clippy::ptr_arg,
    reason = "stub: remove with the first real body"
)]

use std::sync::{Arc, Mutex, RwLock};

use wafio_host_bpf::{RingReader, RuntimeMaps, TraceLinks};
use wafio_host_enforce::Enforcer;
use wafio_host_enrich::Containers;
use wafio_host_model::trace::{ClassCounts, TraceConfig};
use wafio_host_protect::ProtectedSet;
use wafio_host_trace_rules::{ChainTracker, ForwardReport, KillChain, StreamFilter};

use crate::{
    ConfigError, QueuedEvent, Readers, RecentPage, RecentQuery, StartError, StopError,
    TraceSettings, TraceStats, TraceStatus,
};

/// The running pipeline. Clones share it.
#[derive(Clone)]
pub struct TraceRuntime {
    inner: Arc<Inner>,
}

struct Inner {
    maps: Mutex<RuntimeMaps>,
    enforcer: Enforcer,
    protect: ProtectedSet,
    containers: Containers,
    settings: TraceSettings,
    config: RwLock<TraceConfig>,
    filter: RwLock<StreamFilter>,
    tracker: Mutex<ChainTracker>,
}

impl TraceRuntime {
    /// Writes the default config, then starts one thread for each ring.
    pub fn start(
        links: TraceLinks,
        maps: RuntimeMaps,
        rings: (RingReader, Option<RingReader>),
        enforcer: Enforcer,
        protect: ProtectedSet,
        containers: Containers,
        settings: TraceSettings,
    ) -> Result<(Self, Readers), StartError> {
        todo!()
    }

    /// Takes events to send, oldest first. Those the stream's filter holds back do not count against `limit`.
    pub fn drain(&self, limit: usize, out: &mut Vec<QueuedEvent>) {
        todo!()
    }

    pub fn queued(&self) -> usize {
        todo!()
    }

    /// The queue holds an event that should not wait for the next batch.
    pub fn urgent(&self) -> bool {
        todo!()
    }

    /// Leaves the send queue alone.
    pub fn recent(&self, query: &RecentQuery) -> RecentPage {
        todo!()
    }

    /// Drops the progress and the arms of the chains before.
    pub fn set_kill_chains(&self, chains: Vec<KillChain>) {
        todo!()
    }

    /// For the stream that is open now. An event queued under another filter is decided again at the drain.
    pub fn set_forward_filter(&self, filter: StreamFilter) {
        todo!()
    }

    /// The hits since the last call.
    pub fn take_forward_report(&self) -> ForwardReport {
        todo!()
    }

    pub fn config(&self) -> TraceConfig {
        todo!()
    }

    pub fn set_config(&self, config: TraceConfig) -> Result<(), ConfigError> {
        todo!()
    }

    pub fn note_delivery_loss(&self, by_class: ClassCounts) {
        todo!()
    }

    pub fn status(&self) -> TraceStatus {
        todo!()
    }

    pub fn stats(&self) -> TraceStats {
        todo!()
    }

    /// Ends the threads and detaches the programs. Other clones keep their reads until they drop.
    pub fn stop(self, readers: Readers) -> Result<(), StopError> {
        todo!()
    }
}

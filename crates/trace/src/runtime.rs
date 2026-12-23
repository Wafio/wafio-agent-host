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

    /// A pipeline without the kernel's rings: no thread runs and no event arrives.
    #[cfg(any(test, feature = "fake"))]
    pub fn without_rings(
        maps: RuntimeMaps,
        enforcer: Enforcer,
        protect: ProtectedSet,
        containers: Containers,
        settings: TraceSettings,
    ) -> Self {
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

    /// Drops the progress and the arms of the chains before. An equal list in the same order changes nothing; another
    /// one replaces the tracker and calls `Enforcer::clear_arms` with the tracker still locked, so no step of the old
    /// chains arms afterwards.
    pub fn set_kill_chains(&self, chains: Vec<KillChain>) {
        todo!()
    }

    /// Called with [`StreamFilter::Off`] when a stream ends, and before the last batch of a stop, then for each filter a
    /// stream carries. An event queued under another filter is decided again at the drain. Hits not reported yet stay.
    pub fn set_forward_filter(&self, filter: StreamFilter) {
        todo!()
    }

    /// The hits since the last call, at most 65,536 of a rule; the rest waits for the next report. `Off` clears the digest
    /// and keeps the hits. A hit is a suppressed or unstored event with a rule id.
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

    /// Ends the threads and detaches the programs. Other clones keep their reads until they drop. Call from
    /// `spawn_blocking`, never from an async task.
    pub fn stop(self, readers: Readers) -> Result<(), StopError> {
        todo!()
    }
}

const _: () = {
    const fn shared<T: Send + Sync>() {}
    const fn sent<T: Send>() {}
    shared::<TraceRuntime>();
    sent::<Readers>();
};

use std::sync::{Arc, PoisonError, atomic::Ordering};

use tracing::{info, warn};
use wafio_host_bpf::{MapError, RingReader, RuntimeMaps, TraceLinks, abi};
use wafio_host_enforce::Enforcer;
use wafio_host_enrich::Containers;
use wafio_host_model::trace::{ClassCounts, TraceConfig};
use wafio_host_protect::ProtectedSet;
use wafio_host_trace_rules::{ForwardReport, KillChain, StreamFilter};

use crate::{
    ConfigError, QueuedEvent, Readers, RecentPage, RecentQuery, StartError, StopError,
    TraceSettings, TraceStats, TraceStatus,
    boot::Boot,
    config, open_results,
    pipeline::{Arranged, Parts, Pipeline, lock},
    report,
};

#[cfg(test)]
mod tests;

/// Writes the start config again, for a caller that did not prepare it, and returns what the kernel holds.
fn start_config(maps: &mut RuntimeMaps, agent_pid: u32) -> TraceConfig {
    // The rules the kernel enforces work without it, so a failed write is a warning.
    let kernel = match TraceRuntime::prepare(maps, agent_pid) {
        Ok(()) => config::for_kernel(&config::initial(), agent_pid),
        Err(error) => {
            warn!("[trace] warning: failed to write default trace config: {error}");
            // What the kernel holds instead.
            abi::TraceConfig::default()
        }
    };
    config::from_kernel(&kernel)
}

/// The running pipeline. Clones share it.
#[derive(Clone)]
pub struct TraceRuntime {
    inner: Arc<Pipeline>,
}

impl TraceRuntime {
    /// Writes the start config. Call between `take_maps` and `TraceProgram::attach`: until it is written the programs
    /// report nothing, and nothing counts what they skip.
    pub fn prepare(maps: &mut RuntimeMaps, agent_pid: u32) -> Result<(), MapError> {
        let kernel = config::for_kernel(&config::initial(), agent_pid);
        maps.config.insert(&0, &kernel)
    }

    /// Writes the default config, then starts one thread for each ring.
    pub fn start(
        links: TraceLinks,
        mut maps: RuntimeMaps,
        rings: (RingReader, Option<RingReader>),
        enforcer: Enforcer,
        protect: ProtectedSet,
        containers: Containers,
        settings: TraceSettings,
    ) -> Result<(Self, Readers), StartError> {
        let config = start_config(&mut maps, settings.agent_pid);
        let open_results = open_results::arm(&mut maps, settings.attach.open_results);
        check_protection(&protect, settings.attach.protection_inherited);
        let parts = Parts {
            maps,
            enforcer,
            protect,
            containers,
            settings,
        };
        let arranged = Arranged {
            open_results,
            priority_ring: rings.1.is_some(),
        };
        let inner = Arc::new(Pipeline::new(parts, config, arranged));
        let readers = Readers::spawn(&inner, links, rings, &Boot::read())?;
        Ok((Self { inner }, readers))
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
        let kernel = config::for_kernel(&config::initial(), settings.agent_pid);
        let parts = Parts {
            maps,
            enforcer,
            protect,
            containers,
            settings,
        };
        let config = config::from_kernel(&kernel);
        let inner = Pipeline::new(parts, config, Arranged::default());
        Self {
            inner: Arc::new(inner),
        }
    }

    /// Takes events to send, oldest first. Those the stream's filter holds back do not count against `limit`.
    pub fn drain(&self, limit: usize, out: &mut Vec<QueuedEvent>) {
        self.inner.drain(limit, out);
    }

    pub fn queued(&self) -> usize {
        lock(&self.inner.queue).len()
    }

    /// The queue holds an event that should not wait for the next batch.
    pub fn urgent(&self) -> bool {
        lock(&self.inner.queue).urgent()
    }

    /// Leaves the send queue alone.
    pub fn recent(&self, query: &RecentQuery) -> RecentPage {
        lock(&self.inner.recent).page(query)
    }

    /// Drops the progress and the arms of the chains before. An equal list in the same order changes nothing; another
    /// one replaces the tracker and calls `Enforcer::clear_arms` with the tracker still locked, so no step of the old
    /// chains arms afterwards.
    pub fn set_kill_chains(&self, chains: Vec<KillChain>) {
        let count = chains.len();
        let disarm = || self.inner.enforcer.clear_arms();
        if self.inner.chains.replace(chains, disarm) {
            info!("[trace] correlation enforcement: {count} kill chains");
        }
    }

    /// Called with [`StreamFilter::Off`] when a stream ends, and before the last batch of a stop, then for each filter a
    /// stream carries. An event queued under another filter is decided again at the drain. Hits not reported yet stay.
    pub fn set_forward_filter(&self, filter: StreamFilter) {
        self.inner.forward.set(filter);
    }

    /// The hits since the last call, at most 65,536 of a rule; the rest waits for the next report. `Off` clears the digest
    /// and keeps the hits. A hit is a suppressed or unstored event with a rule id.
    pub fn take_forward_report(&self) -> ForwardReport {
        self.inner.forward.report()
    }

    pub fn config(&self) -> TraceConfig {
        let config = self.inner.config.read();
        config.unwrap_or_else(PoisonError::into_inner).clone()
    }

    pub fn set_config(&self, config: TraceConfig) -> Result<(), ConfigError> {
        config.check()?;
        let kernel = config::for_kernel(&config, self.inner.settings.agent_pid);
        // Held over the write, so the config that is read is the one the kernel holds.
        let held = self.inner.config.write();
        let mut held = held.unwrap_or_else(PoisonError::into_inner);
        lock(&self.inner.maps).config.insert(&0, &kernel)?;
        *held = config::from_kernel(&kernel);
        Ok(())
    }

    /// Counts the events of batches that were given up without a receipt of the control plane.
    pub fn note_delivery_loss(&self, by_class: ClassCounts) {
        let mut lost = lock(&self.inner.delivery_lost);
        lost.significant = lost.significant.saturating_add(by_class.significant);
        lost.watched = lost.watched.saturating_add(by_class.watched);
        lost.noise = lost.noise.saturating_add(by_class.noise);
    }

    pub fn status(&self) -> TraceStatus {
        report::status(&self.inner)
    }

    pub fn stats(&self) -> TraceStats {
        report::stats(&self.inner)
    }

    /// Ends the threads and detaches the programs. Other clones keep their reads until they drop. Call from
    /// `spawn_blocking`, never from an async task.
    pub fn stop(self, readers: Readers) -> Result<(), StopError> {
        self.inner.running.store(false, Ordering::Relaxed);
        let stopped = readers.stop();
        let events = self.inner.decoded.load(Ordering::Relaxed);
        info!("[trace] trace manager stopped (processed {events} events)");
        stopped
    }
}

/// Says in the log which processes the agent will never kill, and where one has no protection.
fn check_protection(protect: &ProtectedSet, inherited: bool) {
    if inherited {
        protect.allow_inheritance();
    }
    let check = protect.self_check();
    info!("[trace] {check}");
    for warning in check.warnings() {
        warn!("[trace] {warning}");
    }
}

const _: () = {
    const fn shared<T: Send + Sync>() {}
    const fn sent<T: Send>() {}
    shared::<TraceRuntime>();
    sent::<Readers>();
};

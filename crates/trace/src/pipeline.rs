//! What the ring threads, the periodic work and the callers share, and the way of an event through it.

use std::{
    sync::{
        Arc, Mutex, MutexGuard, PoisonError, RwLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Instant,
};

use tracing::{debug, warn};
use wafio_host_bpf::RuntimeMaps;
use wafio_host_enforce::Enforcer;
use wafio_host_enrich::{Containers, Placement};
use wafio_host_model::{
    Timestamp,
    trace::{Action, ClassCounts, Observed, Severity, StandardView, TraceConfig, TraceEvent},
};
use wafio_host_protect::ProtectedSet;

use crate::{
    QueuedEvent, TraceSettings,
    chains::Chains,
    counters,
    decode::Decoder,
    forward::Forward,
    loss::{ByKind, History, RingLoss, Totals, Watch},
    map_usage::Usage,
    queue::{Queued, SendQueue},
    recent::Recent,
};

#[cfg(test)]
mod tests;

/// No lock of the pipeline is held across work that can panic, and what a lock guards stays whole if one did.
pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What a pipeline is made of.
pub(crate) struct Parts {
    pub(crate) maps: RuntimeMaps,
    pub(crate) enforcer: Enforcer,
    pub(crate) protect: ProtectedSet,
    pub(crate) containers: Containers,
    pub(crate) settings: TraceSettings,
}

/// What was arranged with the kernel at the start.
#[derive(Clone, Copy, Default)]
pub(crate) struct Arranged {
    /// The kernel holds opens back for their result.
    pub(crate) open_results: bool,
    /// The kill candidates have a ring and a thread of their own.
    pub(crate) priority_ring: bool,
}

pub(crate) struct Pipeline {
    pub(crate) maps: Mutex<RuntimeMaps>,
    pub(crate) enforcer: Enforcer,
    pub(crate) protect: ProtectedSet,
    pub(crate) containers: Containers,
    pub(crate) settings: TraceSettings,
    pub(crate) config: RwLock<TraceConfig>,
    pub(crate) forward: Forward,
    pub(crate) chains: Chains,
    pub(crate) recent: Mutex<Recent>,
    pub(crate) queue: Mutex<SendQueue>,
    pub(crate) history: Mutex<History>,
    pub(crate) delivery_lost: Mutex<ClassCounts>,
    pub(crate) map_usage: Mutex<Usage>,
    /// Records that became events, and those that could not.
    pub(crate) decoded: AtomicU64,
    pub(crate) undecodable: AtomicU64,
    pub(crate) started: Instant,
    pub(crate) running: AtomicBool,
    pub(crate) arranged: Arranged,
}

impl Pipeline {
    pub(crate) fn new(parts: Parts, config: TraceConfig, arranged: Arranged) -> Self {
        Self {
            maps: Mutex::new(parts.maps),
            enforcer: parts.enforcer,
            protect: parts.protect,
            containers: parts.containers,
            settings: parts.settings,
            config: RwLock::new(config),
            forward: Forward::default(),
            chains: Chains::new(),
            recent: Mutex::new(Recent::new()),
            queue: Mutex::new(SendQueue::new()),
            history: Mutex::new(History::new()),
            delivery_lost: Mutex::default(),
            map_usage: Mutex::default(),
            decoded: AtomicU64::new(0),
            undecodable: AtomicU64::new(0),
            started: Instant::now(),
            running: AtomicBool::new(true),
            arranged,
        }
    }

    /// One ring record. Policies and chains see the event first, and may mark it as killed.
    pub(crate) fn ingest(&self, decoder: &Decoder, record: &[u8]) {
        let mut observed = match decoder.decode(record) {
            Ok(observed) => observed,
            Err(error) => {
                self.undecodable.fetch_add(1, Ordering::Relaxed);
                debug!("[trace] {error}");
                return;
            }
        };
        self.decoded.fetch_add(1, Ordering::Relaxed);
        self.apply_stored(&mut observed);
        self.store(observed.event);
    }

    /// Runs the policies and the chains on what they see of the event, and puts the outcome on the event.
    fn apply_stored(&self, observed: &mut Observed) {
        self.enforcer.on_event(observed);
        if let StandardView::Changed(view) = &mut observed.standard {
            let done = &observed.event;
            (view.action, view.policy_id) = (done.action, done.policy_id);
            (view.signal_outcome, view.signal_error) = (done.signal_outcome, done.signal_error);
        }
        let filter = self.forward.filter();
        let held = observed
            .standard()
            .and_then(|view| self.chains.observe(view, filter.as_deref()));
        if let Some(held) = held {
            self.enforcer
                .on_chain_steps(&held.steps, &mut observed.event);
        }
        // A call that gives no right on the host was judged with its severity there; if nothing acted, it is LOW.
        if observed.marks.no_host_right && observed.event.action == Action::Monitor {
            observed.event.severity = Severity::Low;
        }
    }

    /// Into the recent events, and into the send queue unless the filter holds it.
    pub(crate) fn store(&self, event: TraceEvent) {
        let event = Arc::new(event);
        lock(&self.recent).push(&event);
        self.send(event);
    }

    /// Into the send queue only. An event of a container not seen yet is decided when it leaves.
    pub(crate) fn send(&self, event: Arc<TraceEvent>) {
        let (container, known) = match self.containers.place(event.cgroup_id, event.pid) {
            Placement::Container(container) => (Some(container), true),
            Placement::Host => (None, true),
            Placement::Unknown => (None, false),
        };
        let mut decided = None;
        if known {
            let (sends, generation) = self.forward.decide(&event, container.as_deref());
            if !sends {
                return;
            }
            decided = Some(generation);
        }
        let class = self.enforcer.keep_names().class_of(&event);
        lock(&self.queue).push(Queued {
            item: QueuedEvent {
                event,
                class,
                container,
            },
            decided,
        });
    }

    /// Appends at most `limit` events to `out`.
    pub(crate) fn drain(&self, limit: usize, out: &mut Vec<QueuedEvent>) {
        let start = out.len();
        let mut batch = Vec::new();
        loop {
            let room = limit.saturating_sub(out.len() - start);
            lock(&self.queue).pop(room, &mut batch);
            if batch.is_empty() {
                return;
            }
            let generation = self.forward.generation();
            out.extend(
                batch
                    .drain(..)
                    .filter_map(|queued| self.decide(queued, generation)),
            );
        }
    }

    /// An event queued under another filter, or before its container was known, is decided now.
    fn decide(&self, queued: Queued, generation: u64) -> Option<QueuedEvent> {
        let mut item = queued.item;
        if queued.decided == Some(generation) {
            return Some(item);
        }
        if item.container.is_none() {
            item.container = self.containers.lookup(item.event.cgroup_id);
        }
        let (sends, _) = self.forward.decide(&item.event, item.container.as_deref());
        sends.then_some(item)
    }

    /// The results of kills that were left to the kernel. They complete events that are stored already.
    pub(crate) fn collect_outcomes(&self, outcomes: &mut Vec<TraceEvent>) {
        self.enforcer.take_outcomes(outcomes);
        for event in outcomes.drain(..) {
            self.send(Arc::new(event));
        }
    }

    pub(crate) fn loss_totals(&self, kernel: u64) -> Totals {
        Totals {
            kernel,
            queue: lock(&self.queue).lost(),
            delivery: *lock(&self.delivery_lost),
        }
    }

    fn kernel_losses(&self) -> Option<(RingLoss, ByKind)> {
        let maps = lock(&self.maps);
        Some((counters::ring_loss(&maps)?, counters::shed(&maps)?))
    }

    /// The counts to compare the first check with; `None` when the kernel's cannot be read yet.
    pub(crate) fn watch(&self) -> Option<Watch> {
        let (ring, shed) = self.kernel_losses()?;
        Some(Watch::from(ring, self.loss_totals(ring.dropped), shed))
    }

    /// Reports what was lost since the last check as events, and books it on this minute. A check that cannot read the
    /// kernel's counters changes nothing.
    pub(crate) fn check_losses(&self, watch: &mut Option<Watch>, id_prefix: &str, now: Timestamp) {
        let Some((ring, shed)) = self.kernel_losses() else {
            return;
        };
        let totals = self.loss_totals(ring.dropped);
        let watch = watch.get_or_insert_with(|| Watch::from(ring, totals, shed));
        for alert in watch.check(ring, totals, &shed) {
            warn!("[trace] WARNING: {}", alert.description);
            self.store(alert.event(id_prefix, self.settings.agent_pid, now));
        }
        lock(&self.history).observe(now, totals);
    }

    pub(crate) fn sample_maps(&self, now: Timestamp) {
        let maps = lock(&self.maps);
        lock(&self.map_usage).sample(&maps, &self.settings.sizes, now);
    }
}

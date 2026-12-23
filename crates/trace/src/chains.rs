//! Feeds events to the chain tracker that both ring threads share, and hands its steps to the enforcer.

use std::sync::{
    Mutex, MutexGuard, PoisonError,
    atomic::{AtomicBool, Ordering},
};

use wafio_host_model::trace::TraceEvent;
use wafio_host_trace_rules::{ChainEvent, ChainStep, ChainTracker, ForwardFilter, KillChain};

#[cfg(test)]
mod tests;

/// The steps of one event, with the tracker still locked. Hold it until they are applied: the kernel must get the arms
/// in the order the tracker made them, also with two ring threads.
pub(crate) struct Steps<'a> {
    pub(crate) steps: Vec<ChainStep>,
    _tracker: MutexGuard<'a, ChainTracker>,
}

pub(crate) struct Chains {
    tracker: Mutex<ChainTracker>,
    /// Kept beside the tracker: the ring thread asks before every wait.
    can_arm: AtomicBool,
}

impl Chains {
    pub(crate) fn new() -> Self {
        Self {
            tracker: Mutex::new(ChainTracker::new(Vec::new())),
            can_arm: AtomicBool::new(false),
        }
    }

    fn tracker(&self) -> MutexGuard<'_, ChainTracker> {
        self.tracker.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Says whether the chains changed. New ones start without progress, and `disarm` takes the old arms away while
    /// the tracker is locked, so no step of the old chains can arm after it.
    pub(crate) fn replace(&self, chains: Vec<KillChain>, disarm: impl FnOnce()) -> bool {
        let mut tracker = self.tracker();
        if tracker.chains() == chains {
            return false;
        }
        let can_arm = chains.iter().any(KillChain::can_arm);
        self.can_arm.store(can_arm, Ordering::Relaxed);
        *tracker = ChainTracker::new(chains);
        disarm();
        true
    }

    pub(crate) fn len(&self) -> usize {
        self.tracker().chains().len()
    }

    /// A chain ends in a step the kernel can deny.
    pub(crate) fn can_arm(&self) -> bool {
        self.can_arm.load(Ordering::Relaxed)
    }

    /// What the event did to the chains. An event the control plane suppresses moves none.
    pub(crate) fn observe(
        &self,
        event: &TraceEvent,
        filter: Option<&ForwardFilter>,
    ) -> Option<Steps<'_>> {
        let concerned = |chain: &KillChain| chain.concerns(event);
        if !self.tracker().chains().iter().any(concerned) {
            return None;
        }
        // Classified outside the lock: the other ring thread waits for it.
        let view = match filter {
            Some(filter) => filter.correlation_view(event),
            None => Some(ChainEvent::unclassified(event)),
        };
        let view = view?;
        let mut tracker = self.tracker();
        let steps = tracker.observe(&view);
        (!steps.is_empty()).then_some(Steps {
            steps,
            _tracker: tracker,
        })
    }
}

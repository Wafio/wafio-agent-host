//! Feeds events to the chain tracker that both ring threads share, and hands its steps to the enforcer.

use std::sync::{
    Mutex, MutexGuard, PoisonError,
    atomic::{AtomicBool, Ordering},
};

use wafio_host_model::trace::TraceEvent;
use wafio_host_trace_rules::{ChainEvent, ChainStep, ChainTracker, ForwardFilter, KillChain};

#[cfg(test)]
mod tests;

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

    /// Says whether the chains changed. New ones start without progress, and the caller takes the old arms away.
    pub(crate) fn replace(&self, chains: Vec<KillChain>) -> bool {
        let mut tracker = self.tracker();
        if tracker.chains() == chains {
            return false;
        }
        let can_arm = chains.iter().any(KillChain::can_arm);
        self.can_arm.store(can_arm, Ordering::Relaxed);
        *tracker = ChainTracker::new(chains);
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
    ) -> Vec<ChainStep> {
        let concerned = |chain: &KillChain| chain.concerns(event);
        if !self.tracker().chains().iter().any(concerned) {
            return Vec::new();
        }
        // Classified outside the lock: the other ring thread waits for it.
        let view = match filter {
            Some(filter) => filter.correlation_view(event),
            None => Some(ChainEvent::unclassified(event)),
        };
        view.map_or_else(Vec::new, |view| self.tracker().observe(&view))
    }
}

//! Decides with the stream's filter whether an event goes to the send queue, and counts the ones held back.
//!
//! An event whose container is not known yet is left for the drain: `None` would tell the filter that it has none.

use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex, PoisonError, RwLock,
        atomic::{AtomicU64, Ordering},
    },
};

use wafio_host_model::trace::{ContainerInfo, TraceEvent};
use wafio_host_trace_rules::{FilterState, ForwardFilter, ForwardReport, StreamFilter, Verdict};

#[cfg(test)]
mod tests;

/// The control plane keeps no more of the count of a rule from one report.
const MAX_HITS: u64 = 1 << 16;

/// The filter in force and the number of times it was set.
#[derive(Default)]
struct Current {
    filter: StreamFilter,
    generation: u64,
}

#[derive(Default)]
pub(crate) struct Forward {
    current: RwLock<Current>,
    /// Rule hits of held events that no report has carried yet. They outlive the stream.
    hits: Mutex<BTreeMap<String, u64>>,
    suppressed: AtomicU64,
    unstored: AtomicU64,
}

/// What the status says of the filter.
pub(crate) struct ForwardState {
    pub(crate) state: FilterState,
    pub(crate) digest: String,
    pub(crate) suppressed: u64,
    pub(crate) unstored: u64,
}

impl Forward {
    pub(crate) fn set(&self, filter: StreamFilter) {
        let mut current = self.current.write().unwrap_or_else(PoisonError::into_inner);
        current.filter = filter;
        current.generation += 1;
    }

    /// The filter in force; `None` sends everything.
    pub(crate) fn filter(&self) -> Option<Arc<ForwardFilter>> {
        let current = self.current.read().unwrap_or_else(PoisonError::into_inner);
        match &current.filter {
            StreamFilter::Active(filter) => Some(Arc::clone(filter)),
            StreamFilter::Off | StreamFilter::Refused(_) => None,
        }
    }

    /// Counts the filters set.
    pub(crate) fn generation(&self) -> u64 {
        let current = self.current.read().unwrap_or_else(PoisonError::into_inner);
        current.generation
    }

    /// Whether the event goes to the send queue, and under which filter. A held one is counted, so ask once for each.
    pub(crate) fn decide(
        &self,
        event: &TraceEvent,
        container: Option<&ContainerInfo>,
    ) -> (bool, u64) {
        // Held over the count: once `set` has returned, the filter before it counts nothing more.
        let current = self.current.read().unwrap_or_else(PoisonError::into_inner);
        let StreamFilter::Active(filter) = &current.filter else {
            return (true, current.generation);
        };
        let (counter, rule) = match filter.decide(event, container) {
            Verdict::Send => return (true, current.generation),
            Verdict::Suppressed { rule_id } => (&self.suppressed, Some(rule_id)),
            Verdict::NotStored { rule_id } => (&self.unstored, rule_id),
        };
        counter.fetch_add(1, Ordering::Relaxed);
        if let Some(rule) = rule {
            let mut hits = self.hits.lock().unwrap_or_else(PoisonError::into_inner);
            let count = hits.entry(rule).or_default();
            *count = count.saturating_add(1);
        }
        (false, current.generation)
    }

    pub(crate) fn report(&self) -> ForwardReport {
        let digest = self.state().digest;
        let mut hits = self.hits.lock().unwrap_or_else(PoisonError::into_inner);
        let mut rule_hits = std::mem::take(&mut *hits);
        for (rule, count) in &mut rule_hits {
            if *count > MAX_HITS {
                hits.insert(rule.clone(), *count - MAX_HITS);
                *count = MAX_HITS;
            }
        }
        ForwardReport { digest, rule_hits }
    }

    pub(crate) fn state(&self) -> ForwardState {
        let current = self.current.read().unwrap_or_else(PoisonError::into_inner);
        ForwardState {
            state: current.filter.state(),
            digest: current.filter.digest().to_owned(),
            suppressed: self.suppressed.load(Ordering::Relaxed),
            unstored: self.unstored.load(Ordering::Relaxed),
        }
    }
}

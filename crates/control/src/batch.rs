//! What one telemetry batch carries, before it is encoded.

use std::{collections::BTreeMap, sync::Arc};

use serde_json::value::RawValue;
use wafio_host_model::{
    firewall::{FirewallEvent, FirewallMetrics},
    trace::{ClassCounts, ContainerInfo, EnforcementEntry, QueueClass, TraceEvent},
};
use wafio_host_trace_rules::ForwardReport;

#[derive(Clone, Debug)]
pub struct TraceRecord {
    pub event: Arc<TraceEvent>,
    pub class: QueueClass,
    pub container: Option<Arc<ContainerInfo>>,
}

/// Events and counters, several times a second while someone watches.
#[derive(Debug, Default)]
pub struct FastBatch {
    pub firewall_events: Vec<FirewallEvent>,
    pub trace_events: Vec<TraceRecord>,
    pub enforcement: Vec<EnforcementEntry>,
    pub metrics: Option<FirewallMetrics>,
    pub forward: Option<ForwardReport>,
}

/// Status and snapshots, every few seconds at most. Each part is JSON; `None` leaves it out.
#[derive(Debug, Default)]
pub struct SlowBatch {
    pub host_info: Option<Box<RawValue>>,
    pub firewall_status: Option<Box<RawValue>>,
    pub trace_status: Option<Box<RawValue>>,
    pub trace_stats: Option<Box<RawValue>>,
    pub connections: Option<Box<RawValue>>,
    pub bandwidth: Option<Box<RawValue>>,
    /// Rule hits by wire name, such as `blocklist`. Each list has a stable order: an unchanged one is not sent again.
    pub rule_stats: BTreeMap<&'static str, Box<RawValue>>,
}

/// What a batch that never arrives has lost.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BatchCounts {
    /// All events, those of the trace included.
    pub events: usize,
    pub trace: ClassCounts,
}

impl FastBatch {
    /// Metrics, events or held-back rule hits: something to send.
    pub(crate) fn has_content(&self) -> bool {
        self.metrics.is_some()
            || self.counts().events > 0
            || self
                .forward
                .as_ref()
                .is_some_and(|report| !report.rule_hits.is_empty())
    }

    /// A kind reached `limit`, so more is probably waiting.
    pub(crate) fn is_full(&self, limit: usize) -> bool {
        self.firewall_events.len() >= limit
            || self.trace_events.len() >= limit
            || self.enforcement.len() >= limit
    }

    /// Keeps the first half of the events here and returns the others; `None` when there are fewer than two.
    /// Metrics and rule hits stay with the first half.
    pub(crate) fn split(&mut self) -> Option<Self> {
        let events = self.counts().events;
        if events < 2 {
            return None;
        }
        let mut keep = events / 2;
        let firewall_events = take_after(&mut self.firewall_events, &mut keep);
        let trace_events = take_after(&mut self.trace_events, &mut keep);
        let enforcement = take_after(&mut self.enforcement, &mut keep);
        let forward = self.forward.as_ref().map(|report| ForwardReport {
            digest: report.digest.clone(),
            rule_hits: BTreeMap::new(),
        });
        Some(Self {
            firewall_events,
            trace_events,
            enforcement,
            forward,
            ..Self::default()
        })
    }

    /// The bytes of the long texts, which decide how long the batch is as JSON.
    pub(crate) fn text_bytes(&self) -> usize {
        let traced = self.trace_events.iter().map(|record| &*record.event);
        let enforced = self.enforcement.iter().map(|entry| &entry.event);
        traced
            .chain(enforced)
            .map(|event| {
                event.filename.len()
                    + event.args.len()
                    + event.cwd.len()
                    + event.description.len()
            })
            .sum()
    }

    pub fn counts(&self) -> BatchCounts {
        let mut trace = ClassCounts::default();
        for record in &self.trace_events {
            trace.add(record.class, 1);
        }
        BatchCounts {
            events: self.firewall_events.len() + self.trace_events.len() + self.enforcement.len(),
            trace,
        }
    }
}

/// Splits off what `list` holds beyond the `keep` entries still to stay, and counts down what did.
fn take_after<T>(list: &mut Vec<T>, keep: &mut usize) -> Vec<T> {
    let rest = list.split_off(list.len().min(*keep));
    *keep -= list.len();
    rest
}

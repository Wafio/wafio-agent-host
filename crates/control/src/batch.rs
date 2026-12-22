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

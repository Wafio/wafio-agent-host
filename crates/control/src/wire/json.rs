//! A batch as the JSON that every control plane reads.

use std::collections::BTreeMap;

use serde::{Serialize, Serializer};
use serde_json::value::RawValue;
use wafio_host_model::{
    firewall::{FirewallEvent, FirewallMetrics},
    trace::{EnforcementEntry, EventRecord},
};
use wafio_host_trace_rules::ForwardReport;

use crate::{DeliveryStats, FastBatch, SlowBatch, TraceRecord, rule_stats::RuleLists};

#[derive(Default, Serialize)]
pub(crate) struct Payload<'a> {
    #[serde(skip_serializing_if = "str::is_empty")]
    pub batch_id: &'a str,
    pub telemetry_delivery: DeliveryStats,
    pub telemetry_send_failures: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    host_info: Option<&'a RawValue>,
    #[serde(rename = "ebpf_status", skip_serializing_if = "Option::is_none")]
    firewall_status: Option<&'a RawValue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    trace_status: Option<&'a RawValue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    metrics: Option<&'a FirewallMetrics>,
    #[serde(rename = "events", skip_serializing_if = "none")]
    firewall_events: &'a [FirewallEvent],
    #[serde(skip_serializing_if = "Option::is_none")]
    connections: Option<&'a RawValue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    bandwidth: Option<&'a RawValue>,
    #[serde(skip_serializing_if = "none", serialize_with = "with_containers")]
    trace_events: &'a [TraceRecord],
    #[serde(skip_serializing_if = "Option::is_none")]
    trace_stats: Option<&'a RawValue>,
    #[serde(skip_serializing_if = "none")]
    enforcement: &'a [EnforcementEntry],
    #[serde(skip_serializing_if = "Option::is_none")]
    rule_stats: Option<&'a BTreeMap<&'static str, Box<RawValue>>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    trace_forward: Option<&'a ForwardReport>,
}

impl<'a> Payload<'a> {
    pub(crate) fn fast(batch: &'a FastBatch) -> Self {
        Self {
            metrics: batch.metrics.as_ref(),
            firewall_events: &batch.firewall_events,
            trace_events: &batch.trace_events,
            enforcement: &batch.enforcement,
            trace_forward: batch.forward.as_ref(),
            ..Self::default()
        }
    }

    /// `rule_stats` is what is left of the batch's rule lists after the unchanged ones are dropped.
    pub(crate) fn slow(batch: &'a SlowBatch, rule_stats: Option<&'a RuleLists>) -> Self {
        Self {
            host_info: batch.host_info.as_deref(),
            firewall_status: batch.firewall_status.as_deref(),
            trace_status: batch.trace_status.as_deref(),
            trace_stats: batch.trace_stats.as_deref(),
            connections: batch.connections.as_deref(),
            bandwidth: batch.bandwidth.as_deref(),
            rule_stats,
            ..Self::default()
        }
    }
}

fn none<T>(list: &&[T]) -> bool {
    list.is_empty()
}

fn with_containers<S: Serializer>(
    records: &&[TraceRecord],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.collect_seq(records.iter().map(|record| EventRecord {
        event: &record.event,
        container: record.container.as_deref(),
    }))
}

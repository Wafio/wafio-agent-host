use std::collections::BTreeMap;

use serde::Serialize;

/// Event counts since the start.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct TraceStats {
    pub kernel_events_dropped: u64,
    /// Low events the kernel held back to keep room in the ring, by event name.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub events_shed: BTreeMap<&'static str, u64>,
    pub total_events: u64,
    /// By event name.
    pub event_counts: BTreeMap<&'static str, u64>,
    pub by_severity: BTreeMap<&'static str, u64>,
    pub by_category: BTreeMap<String, u64>,
    pub buffer_used: u64,
    pub buffer_total: u64,
    pub uptime_ms: i64,
}

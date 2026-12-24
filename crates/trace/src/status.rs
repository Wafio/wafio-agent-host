//! The trace part of the agent's status.

use std::collections::BTreeMap;

use serde::Serialize;
use wafio_host_enforce::LsmState;
use wafio_host_model::MapSizing;
use wafio_host_trace_rules::FilterState;

/// The default is the status of a pipeline that does not run.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct TraceStatus {
    pub enforcement_dropped: u64,
    pub termination_mode: &'static str,
    pub userspace_kill_supported: bool,
    pub expected_probes: usize,
    /// Probe name and the reason it is not attached.
    pub missing_probes: BTreeMap<String, String>,
    pub kernel_events_dropped: u64,
    /// The sum of the three classes below.
    pub queue_dropped: u64,
    pub queue_depth: usize,
    pub queue_dropped_noise: u64,
    pub queue_dropped_watched: u64,
    pub queue_dropped_significant: u64,
    /// Events of batches given up without a receipt of the control plane.
    pub delivery_lost_noise: u64,
    pub delivery_lost_watched: u64,
    pub delivery_lost_significant: u64,
    /// The `recent_` counts cover this many seconds; a loss in the kernel counts as significant.
    pub loss_window_sec: u32,
    pub recent_lost_noise: u64,
    pub recent_lost_watched: u64,
    pub recent_lost_significant: u64,
    /// RFC 3339; empty without a loss since the start.
    pub last_loss_at: String,
    pub running: bool,
    pub probes: usize,
    pub probe_names: Vec<String>,
    pub events_total: u64,
    pub events_dropped: u64,
    pub uptime_ms: i64,
    pub ringbuf_size_mb: u32,
    pub enforcement: bool,
    pub policies_total: usize,
    pub lsm_state: LsmState,
    pub lsm_policies: usize,
    pub lsm_denied: u64,
    pub lsm_denied_killed: u64,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub lsm_policy_ids: Vec<u32>,
    /// The enabled Kill policies the kernel tables can hold, also while blocking is off.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub lsm_candidate_ids: Vec<u32>,
    /// The host set blocking off, so the control plane cannot turn it on.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub lsm_host_off: bool,
    pub lsm_denied_armed: u64,
    /// Operations a Kill policy may have named, not denied because a condition could not be checked.
    pub lsm_unsure: u64,
    pub correlation_rules: usize,
    pub correlation_kills: u64,
    pub correlation_arms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub map_sizing: Option<MapSizing>,
    pub protected_kernel_set: bool,
    pub protected_tgids: usize,
    #[serde(skip_serializing_if = "is_zero")]
    pub protected_fork_refused: u64,
    pub priority_ring: bool,
    pub priority_events_routed: u64,
    pub priority_events_full: u64,
    pub priority_events_lost: u64,
    /// Held back on purpose, unlike `kernel_events_dropped`.
    pub kernel_events_shed: u64,
    /// Runs of the trace programs that the kernel left out; their events are lost.
    pub kernel_runs_skipped: u64,
    /// For the control plane; the local API leaves it out.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub forward_filter: Option<FilterState>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub forward_filter_digest: String,
    /// Events not sent because the control plane would discard them, counted since the start; not a loss.
    pub forward_filtered_suppressed: u64,
    pub forward_filtered_unstored: u64,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub kprobe_probes: Vec<String>,
    /// `false`: every open is reported as an attempt.
    pub open_result: bool,
    pub open_result_known: u64,
    pub open_result_unknown: u64,
}

fn is_zero(count: &u64) -> bool {
    *count == 0
}

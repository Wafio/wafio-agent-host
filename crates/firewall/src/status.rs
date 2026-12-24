//! The firewall part of the agent's status.

use serde::Serialize;
use wafio_host_model::{
    MapSizing, Timestamp,
    firewall::{BlocklistEntry, FullConfig, PortPolicySnapshot},
};

/// The default is the status of a firewall that does not run.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct FirewallStatus {
    pub perf_lost_samples: u64,
    pub decode_failures: u64,
    pub queue_dropped: u64,
    pub queue_depth: usize,
    pub egress_ipv6_supported: bool,
    /// Never absent; empty when everything is covered.
    pub coverage_warnings: Vec<String>,
    pub running: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub interface: String,
    #[serde(skip_serializing_if = "is_zero")]
    pub interface_idx: u32,
    pub xdp_attached: bool,
    pub tc_ingress_attached: bool,
    pub tc_egress_attached: bool,
    #[serde(skip_serializing_if = "str::is_empty")]
    pub xdp_mode: &'static str,
    pub started_at: Timestamp,
    #[serde(skip_serializing_if = "is_no_time")]
    pub uptime_seconds: f64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub pin_path: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub kernel_version: String,
    /// Why the firewall, or a part of it, is not in place, and when it is tried again.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub down_reason: String,
    #[serde(skip_serializing_if = "is_no_instant")]
    pub next_retry_at: Timestamp,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub config: Option<FullConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port_policies: Option<PortPolicySnapshot>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub map_sizing: Option<MapSizing>,
    pub lockout_exemptions: bool,
    /// At most 100 of the jailed addresses; `jail_count` has all.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub jail: Vec<BlocklistEntry>,
    pub jail_count: usize,
    pub geo_allow_supported: bool,
    #[serde(skip_serializing_if = "str::is_empty")]
    pub geo_mode: &'static str,
    pub geo_ranges_v4: usize,
    pub geo_ranges_v6: usize,
    pub allowlist_ports_supported: bool,
    pub allowlist_scoped_skipped: usize,
    #[serde(skip_serializing_if = "str::is_empty")]
    pub geo_degraded_code: &'static str,
    #[serde(skip_serializing_if = "str::is_empty")]
    pub geo_degraded_state: &'static str,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub geo_degraded_message: String,
}

fn is_zero(index: &u32) -> bool {
    *index == 0
}

fn is_no_instant(at: &Timestamp) -> bool {
    at.is_zero()
}

fn is_no_time(seconds: &f64) -> bool {
    *seconds == 0.0
}

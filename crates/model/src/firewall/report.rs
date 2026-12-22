use std::{borrow::Cow, net::IpAddr};

use serde::Serialize;

use super::GuardFinding;
use crate::{Timestamp, wire};

/// What an applied state leaves for the log and the status.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ApplyReport {
    pub warnings: Vec<GuardFinding>,
    /// Allowlist entries with ports that the loaded object cannot match, so they are not in force.
    pub scoped_entries_skipped: usize,
    pub geo_degraded: Option<GeoDegraded>,
}

/// Why the desired country rules are not the ones in force.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GeoDegraded {
    pub code: &'static str,
    /// What is in force instead.
    pub state: &'static str,
    pub message: String,
}

/// One packet the dataplane reported.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct FirewallEvent {
    pub timestamp: Timestamp,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    pub proto: Cow<'static, str>,
    pub action: Cow<'static, str>,
    pub reason: Cow<'static, str>,
    #[serde(skip_serializing_if = "str::is_empty")]
    pub tcp_flags: Box<str>,
    pub pkt_len: u32,
    #[serde(skip_serializing_if = "wire::is_empty")]
    pub rule_id: u32,
    #[serde(skip_serializing_if = "str::is_empty")]
    pub geo_mode: &'static str,
}

/// Counters since the objects were loaded, and the rates between the last two readings.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct FirewallMetrics {
    pub rx_packets: u64,
    pub rx_bytes: u64,
    pub tx_packets: u64,
    pub tx_bytes: u64,
    pub dropped_packets: u64,
    pub dropped_bytes: u64,
    pub ratelimited_packets: u64,
    pub synflood_drops: u64,
    pub blocklist_drops: u64,
    pub allowlist_passes: u64,
    pub geoblock_drops: u64,
    pub conntrack_entries: u64,
    pub port_scan_drops: u64,
    pub port_policy_drops: u64,
    pub egress_ip_drops: u64,
    pub pps: f64,
    pub bps: f64,
    pub drop_rate_pct: f64,
    pub timestamp: Timestamp,
    /// Packets the monitor mode let through that the rules would drop.
    pub would_drop_packets: u64,
    pub would_drop_bytes: u64,
    pub state_table_full: u64,
    pub packet_parse_failures: u64,
    pub syn_pressure_drops: u64,
}

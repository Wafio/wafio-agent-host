//! What the maps hold now, as the reports and the local API show it.

use std::net::IpAddr;

use serde::Serialize;
use wafio_host_model::{
    Timestamp,
    firewall::{AllowlistEntry, BlocklistEntry, GeoMode, PortPolicy},
};

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Connection {
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    pub proto: &'static str,
    pub state: &'static str,
    pub first_seen: Timestamp,
    pub last_seen: Timestamp,
    pub packets: u64,
    pub bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct BandwidthRow {
    pub ip: IpAddr,
    pub ingress_bytes: u64,
    pub egress_bytes: u64,
    pub ingress_packets: u64,
    pub egress_packets: u64,
    pub ingress_bps: f64,
    pub egress_bps: f64,
}

/// The lists with their hit counters.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct RuleHits {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub blocklist: Vec<BlocklistEntry>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub allowlist: Vec<AllowlistEntry>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub port_policies: Vec<PortPolicy>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub egress_blocklist: Vec<BlocklistEntry>,
}

/// The country rules in force.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GeoPolicy {
    pub mode: GeoMode,
    pub blocked: Vec<String>,
    pub allowed: Vec<String>,
}

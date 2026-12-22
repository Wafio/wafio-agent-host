//! Entries of the address lists and the limits of the maps that hold them.

#![allow(
    unused_variables,
    dead_code,
    reason = "stub: remove with the first real body"
)]

use serde::{Deserialize, Serialize};

use super::GuardFinding;
use crate::{Timestamp, wire};

/// An ingress or egress block, or a jailed address.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BlocklistEntry {
    pub ip: String,
    #[serde(deserialize_with = "wire::null_as_default")]
    pub added_at: Timestamp,
    /// `None` is permanent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<Timestamp>,
    pub hit_count: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AllowlistEntry {
    pub ip: String,
    #[serde(deserialize_with = "wire::null_as_default")]
    pub added_at: Timestamp,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<Timestamp>,
    pub hit_count: u32,
    /// Empty allows every port and protocol, ICMP included.
    #[serde(
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "wire::null_as_default"
    )]
    pub ports: Vec<PortScope>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PortScope {
    pub proto: String,
    pub from: i64,
    /// 0 means the single port `from`.
    #[serde(skip_serializing_if = "wire::is_empty")]
    pub to: i64,
}

/// An entry of a list request to the local API.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct IpEntry {
    pub ip: String,
    /// 0 is permanent.
    #[serde(skip_serializing_if = "wire::is_empty")]
    pub ttl_ms: i64,
    /// Read for the allowlist only.
    #[serde(
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "wire::null_as_default"
    )]
    pub ports: Vec<PortScope>,
}

/// Checks the scopes and brings them into one order without overlaps.
pub fn normalize_scopes(scopes: &[PortScope]) -> Result<Vec<PortScope>, GuardFinding> {
    todo!()
}

/// Whether the entry keeps one of the SSH ports reachable for good, whatever else is dropped.
pub fn lockout_escape(entry: &AllowlistEntry, ssh_ports: &[u16]) -> bool {
    todo!()
}

/// Refuses lists whose prefixes nest deeper than the dataplane follows.
pub fn check_nesting(
    allow: &[AllowlistEntry],
    block: &[BlocklistEntry],
    now: Timestamp,
) -> Result<(), GuardFinding> {
    todo!()
}

/// Refuses an egress list that one of its three maps cannot hold.
pub fn check_egress_capacity(entries: &[BlocklistEntry]) -> Result<(), GuardFinding> {
    todo!()
}

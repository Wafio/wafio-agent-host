//! Entries of the address lists and the limits of the maps that hold them.

mod capacity;
mod nesting;
mod scopes;

use serde::{Deserialize, Serialize};

use crate::{Timestamp, wire};

pub use capacity::{
    ALLOWLIST_CAPACITY, BLOCKLIST_CAPACITY, EGRESS_BLOCKLIST_CAPACITY, check_egress_capacity,
    count_list_prefixes,
};
pub use nesting::check_nesting;
pub(super) use nesting::{check_allow_nesting, check_block_nesting};
pub(super) use scopes::check_allowlist_ports;
pub use scopes::{lockout_escape, normalize_scopes};

/// An entry with a deadline of `now` or earlier no longer counts.
pub(super) fn expired(expires_at: Option<Timestamp>, now: Timestamp) -> bool {
    expires_at.is_some_and(|at| at <= now)
}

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

#[cfg(test)]
mod tests;

//! Port rules.

#![allow(
    unused_variables,
    dead_code,
    reason = "stub: remove with the first real body"
)]

use serde::{Deserialize, Serialize};

use super::GuardFinding;
use crate::{Timestamp, wire};

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PortPolicy {
    pub port: u16,
    /// `tcp`, `udp` or `any`; empty is any.
    pub proto: String,
    /// `ingress`, `egress` or `both`; empty is ingress.
    pub direction: String,
    /// `allow`, `drop` or `log`.
    pub action: String,
    #[serde(skip_serializing_if = "wire::is_empty")]
    pub ttl_ms: i64,
    #[serde(skip_serializing_if = "wire::is_empty")]
    pub hit_count: u64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub added_at: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub expires_at: String,
}

/// The slot of a rule in the map; the rule written last wins it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PortPolicyKey {
    pub port: u16,
    pub proto: String,
    pub direction: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PortPolicyConfig {
    pub enabled: bool,
    /// `allow` or `deny`.
    pub default_ingress: String,
    pub default_egress: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct PortPolicySnapshot {
    pub config: PortPolicyConfig,
    pub policies: Vec<PortPolicy>,
    pub count: usize,
}

impl PortPolicy {
    /// With the defaults of an empty protocol and direction spelled out.
    pub fn key(&self) -> PortPolicyKey {
        todo!()
    }

    pub fn check(&self) -> Result<(), GuardFinding> {
        todo!()
    }

    /// The earlier of `ttl_ms` from `now` and `expires_at`; `None` for a permanent rule.
    pub fn deadline(&self, now: Timestamp) -> Option<Timestamp> {
        todo!()
    }
}

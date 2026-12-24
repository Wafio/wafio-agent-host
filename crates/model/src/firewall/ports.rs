//! Port rules.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::{GuardCode, GuardFinding, clip, protocol_name, protocol_without_ports, quoted};
use crate::{Timestamp, wire};

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PortPolicy {
    /// 0 is a rule for a protocol without ports.
    pub port: u16,
    /// `tcp`, `udp` or `any`; empty is any. With port 0 a name or number of another protocol.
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
    /// What a default deny does with protocols other than TCP and UDP: `allow`, `essential` or `deny`; empty is
    /// allow.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub other_protocols_ingress: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub other_protocols_egress: String,
    /// Who may connect to the control plane past the egress policy: `any_process` or `agents_only`; empty is
    /// any process.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub control_plane_egress: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct PortPolicySnapshot {
    pub config: PortPolicyConfig,
    pub policies: Vec<PortPolicy>,
    pub count: usize,
}

impl PortPolicy {
    /// With the defaults of an empty protocol and direction spelled out, and the protocol of port 0 by its name.
    pub fn key(&self) -> PortPolicyKey {
        let or = |value: &str, default: &str| {
            let value = if value.is_empty() { default } else { value };
            value.to_owned()
        };
        PortPolicyKey {
            port: self.port,
            proto: match protocol_without_ports(&self.proto).filter(|_| self.port == 0) {
                Some(number) => protocol_name(number),
                None => or(&self.proto, "any"),
            },
            direction: or(&self.direction, "ingress"),
        }
    }

    /// Refuses a field the dataplane cannot hold as written.
    pub fn check(&self) -> Result<(), GuardFinding> {
        let Some(reason) = self.fault() else {
            return Ok(());
        };
        let (port, proto, direction) = (self.port, clip(&self.proto), clip(&self.direction));
        Err(GuardFinding::new(
            GuardCode::PortPolicyInvalid,
            format!("invalid port rule: port rule {port}/{proto}/{direction}: {reason}"),
        ))
    }

    fn fault(&self) -> Option<String> {
        let without_ports = protocol_without_ports(&self.proto).is_some();
        Some(if self.port == 0 && !without_ports {
            "port must be 1-65535, or 0 with a protocol other than tcp and udp (a name such as gre, or a number)"
                .to_owned()
        } else if self.port == 0 && self.action != "allow" {
            "a rule with port 0 can only allow".to_owned()
        } else if !matches!(self.action.as_str(), "allow" | "drop" | "log") {
            format!("action {} is not allow, drop or log", quoted(&self.action))
        } else if self.port != 0 && !matches!(self.proto.as_str(), "" | "any" | "tcp" | "udp") {
            format!("protocol {} is not tcp, udp or any", quoted(&self.proto))
        } else if !matches!(self.direction.as_str(), "" | "ingress" | "egress" | "both") {
            let direction = quoted(&self.direction);
            format!("direction {direction} is not ingress, egress or both")
        } else if self.ttl_ms < 0 {
            "ttl_ms must not be negative".to_owned()
        } else if !self.expires_at.is_empty() && self.expires_at.parse::<Timestamp>().is_err() {
            "expires_at is not an RFC 3339 time".to_owned()
        } else {
            return None;
        })
    }

    /// The earlier of `ttl_ms` from `now` and `expires_at`; `None` for a permanent rule.
    pub fn deadline(&self, now: Timestamp) -> Option<Timestamp> {
        let ttl = u64::try_from(self.ttl_ms).ok().filter(|&ttl| ttl > 0);
        let from_ttl = ttl.and_then(|ttl| now.checked_add(Duration::from_millis(ttl)));
        let stated = self.expires_at.parse().ok();
        from_ttl.into_iter().chain(stated).min()
    }
}

#[cfg(test)]
mod tests;

//! Refuses a policy that would cut SSH or the link to the control plane when the dataplane enforces it as written.
//!
//! The control plane runs the same checks before it stores a state.

mod coverage;
mod local;
mod port_table;
mod review;

use serde::{Serialize, Serializer};

use super::{DesiredState, ListChange};
use crate::{Timestamp, ip::PrefixError};

/// The SSH port the check guards when no listener was found.
pub(super) const DEFAULT_SSH_PORT: u16 = 22;
const DEFAULT_CONTROL_PLANE_PORT: u16 = 9090;

/// What the check needs to know about the running host.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HostFacts {
    /// Ports sshd listens on.
    pub ssh_ports: Vec<u16>,
    /// Must equal `!ssh_ports.is_empty()`. The check reads `ssh_ports` only: with none, port 22 is assumed.
    pub ssh_ports_known: bool,
    pub features: FeatureSet,
    /// 0 is the default port, 9090.
    pub control_plane_port: u16,
    /// A control plane is configured and none of its addresses is in the dataplane yet.
    pub control_plane_unpinned: bool,
    /// Entries that have expired by now do not count.
    pub now: Timestamp,
}

/// What the loaded objects can enforce.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FeatureSet {
    /// Replies and the control plane pass before the broad denies.
    pub lockout_exemptions: bool,
    pub geo_allow: bool,
    pub allowlist_ports: bool,
    pub egress_ipv6: bool,
    /// Rules with port 0 and the choice for protocols other than TCP and UDP.
    pub other_protocols: bool,
    /// The pass to the control plane can be limited to the agents.
    pub control_plane_egress: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct GuardFinding {
    pub code: GuardCode,
    #[serde(rename = "message")]
    pub detail: String,
}

impl GuardFinding {
    pub(super) fn new(code: GuardCode, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
        }
    }

    pub(super) fn invalid_ip(error: &PrefixError) -> Self {
        Self::new(GuardCode::InvalidIp, error.to_string())
    }
}

/// Stable codes the dashboard keys on: the refusals first, then the warnings.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum GuardCode {
    ConntrackRequired,
    SshAllowRequired,
    WildcardBlockNeedsAllowlist,
    EgressBlockTooBroad,
    PortPolicyInvalid,
    OtherProtocolsInvalid,
    ControlPlaneEgressInvalid,
    DataplaneOutdated,
    ControlPlaneUnpinned,
    InvalidIp,
    AllowlistNestingTooDeep,
    AllowlistWildcardScoped,
    AllowlistPortsTooMany,
    InvalidPorts,
    AllowlistPortsUnsupported,
    BlocklistNestingTooDeep,
    IpListFull,
    IpListBatch,
    GeoModeInvalid,
    GeoCountryInvalid,
    GeoAllowEmpty,
    GeoAllowUnacknowledged,
    GeoAllowUnsupported,
    GeoAllowNoDataset,
    GeoAllowNoRanges,
    GeoRangesExceedCapacity,

    EgressControlPlaneRuleMissing,
    EgressControlPlaneRuleOpen,
    EgressDnsRuleMissing,
    EgressWildcardBlock,
    OtherProtocolsTunnel,
    OtherProtocolsPing,
    SshPortAssumed,
    GeoAllowActive,
    GeoAllowNoEscape,
}

impl GuardCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ConntrackRequired => "CONNTRACK_REQUIRED",
            Self::SshAllowRequired => "SSH_ALLOW_REQUIRED",
            Self::WildcardBlockNeedsAllowlist => "WILDCARD_BLOCK_NEEDS_ALLOWLIST",
            Self::EgressBlockTooBroad => "EGRESS_BLOCK_TOO_BROAD",
            Self::PortPolicyInvalid => "PORT_POLICY_INVALID",
            Self::OtherProtocolsInvalid => "OTHER_PROTOCOLS_INVALID",
            Self::ControlPlaneEgressInvalid => "CONTROL_PLANE_EGRESS_INVALID",
            Self::DataplaneOutdated => "FIREWALL_DATAPLANE_OUTDATED",
            Self::ControlPlaneUnpinned => "CONTROL_PLANE_UNPINNED",
            Self::InvalidIp => "INVALID_IP",
            Self::AllowlistNestingTooDeep => "ALLOWLIST_NESTING_TOO_DEEP",
            Self::AllowlistWildcardScoped => "ALLOWLIST_WILDCARD_SCOPED",
            Self::AllowlistPortsTooMany => "ALLOWLIST_PORTS_TOO_MANY",
            Self::InvalidPorts => "INVALID_PORTS",
            Self::AllowlistPortsUnsupported => "ALLOWLIST_PORTS_UNSUPPORTED",
            Self::BlocklistNestingTooDeep => "BLOCKLIST_NESTING_TOO_DEEP",
            Self::IpListFull => "IP_LIST_FULL",
            Self::IpListBatch => "IP_LIST_BATCH",
            Self::GeoModeInvalid => "GEO_MODE_INVALID",
            Self::GeoCountryInvalid => "GEO_COUNTRY_INVALID",
            Self::GeoAllowEmpty => "GEO_ALLOW_EMPTY",
            Self::GeoAllowUnacknowledged => "GEO_ALLOW_UNACKNOWLEDGED",
            Self::GeoAllowUnsupported => "GEO_ALLOW_UNSUPPORTED",
            Self::GeoAllowNoDataset => "GEO_ALLOW_NO_DATASET",
            Self::GeoAllowNoRanges => "GEO_ALLOW_NO_RANGES",
            Self::GeoRangesExceedCapacity => "GEO_RANGES_EXCEED_CAPACITY",
            Self::EgressControlPlaneRuleMissing => "EGRESS_CONTROL_PLANE_RULE_MISSING",
            Self::EgressControlPlaneRuleOpen => "EGRESS_CONTROL_PLANE_RULE_OPEN",
            Self::EgressDnsRuleMissing => "EGRESS_DNS_RULE_MISSING",
            Self::EgressWildcardBlock => "EGRESS_WILDCARD_BLOCK",
            Self::OtherProtocolsTunnel => "OTHER_PROTOCOLS_TUNNEL",
            Self::OtherProtocolsPing => "OTHER_PROTOCOLS_PING",
            Self::SshPortAssumed => "SSH_PORT_ASSUMED",
            Self::GeoAllowActive => "GEO_ALLOW_ACTIVE",
            Self::GeoAllowNoEscape => "GEO_ALLOW_NO_ESCAPE",
        }
    }
}

impl Serialize for GuardCode {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

/// `Ok` holds the warnings about a state that is accepted, `Err` every reason to refuse it.
pub fn check_lockout(
    state: &DesiredState,
    host: &HostFacts,
) -> Result<Vec<GuardFinding>, Vec<GuardFinding>> {
    let findings = review::review(state, host);
    if findings.refusals.is_empty() {
        Ok(findings.warnings)
    } else {
        Err(findings.refusals)
    }
}

/// As [`check_lockout`] for the state on the host after one local change. `state` is the state before it, with the
/// `config` the host runs now and the lists as read back from the maps, one entry per prefix: a removal takes an entry
/// only when it names all of its prefixes. Every rule of `UpsertPortPolicies` is checked, so the caller keeps only the
/// last rule of each slot.
pub fn check_local_change(
    change: &ListChange,
    state: &DesiredState,
    host: &HostFacts,
) -> Result<Vec<GuardFinding>, GuardFinding> {
    let Some(next) = local::state_after(change, state, host)? else {
        return Ok(Vec::new());
    };
    let findings = review::review(&next, host);
    match findings.refusals.into_iter().next() {
        Some(refusal) => Err(refusal),
        None => Ok(findings.warnings),
    }
}

#[cfg(test)]
mod tests;

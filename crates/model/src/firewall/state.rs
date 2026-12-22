use serde::Deserialize;

use super::{
    AllowlistEntry, BlocklistEntry, CountryEntry, FullConfig, PortPolicy, PortPolicyConfig,
};
use crate::{trace::TraceConfig, wire};

/// The `ebpf_state` section of a host bundle. A list that is absent or `null` leaves the host's list alone.
#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
#[serde(default)]
pub struct DesiredState {
    /// Absent leaves the host's config as it is. The lockout check then counts connection tracking as off.
    pub config: Option<FullConfig>,
    pub blocklist: Option<Vec<BlocklistEntry>>,
    pub allowlist: Option<Vec<AllowlistEntry>>,
    /// Entries with ports, under a key of their own: an agent that does not know scopes must not allow every port.
    pub allowlist_scoped: Option<Vec<AllowlistEntry>>,
    pub geo_blocked: Option<Vec<CountryEntry>>,
    pub geo_mode: String,
    #[serde(deserialize_with = "wire::null_as_default")]
    pub geo_allowed: Vec<String>,
    pub geo_allow_acknowledged: bool,
    pub port_policies: Option<Vec<PortPolicy>>,
    pub port_policy_config: Option<PortPolicyConfig>,
    pub egress_blocklist: Option<Vec<BlocklistEntry>>,
    /// The owner of the trace pipeline applies this part, not the firewall.
    pub trace_config: Option<TraceConfig>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absent_null_and_empty_lists_differ() {
        let state: DesiredState = serde_json::from_str(
            r#"{"blocklist":null,"allowlist":[],"geo_allowed":null,"port_policies":[{"port":22,"action":"allow"}],
                "egress_blocklist":[{"ip":"203.0.113.7","added_at":"2026-01-02T03:04:05Z","hit_count":3}],"later_key":1}"#,
        )
        .unwrap();
        assert_eq!(state.blocklist, None);
        assert_eq!(state.allowlist, Some(Vec::new()));
        assert_eq!(state.config, None);
        assert_eq!(state.port_policies.unwrap()[0].port, 22);
        let egress = state.egress_blocklist.unwrap();
        assert_eq!(
            (egress[0].ip.as_str(), egress[0].hit_count),
            ("203.0.113.7", 3)
        );
        assert_eq!(egress[0].expires_at, None);
    }
}

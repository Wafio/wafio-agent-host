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
    #[serde(deserialize_with = "wire::optional_object")]
    pub config: Option<FullConfig>,
    #[serde(deserialize_with = "wire::optional_objects")]
    pub blocklist: Option<Vec<BlocklistEntry>>,
    #[serde(deserialize_with = "wire::optional_objects")]
    pub allowlist: Option<Vec<AllowlistEntry>>,
    /// Entries with ports, under a key of their own: an agent that does not know scopes must not allow every port.
    #[serde(deserialize_with = "wire::optional_objects")]
    pub allowlist_scoped: Option<Vec<AllowlistEntry>>,
    #[serde(deserialize_with = "wire::optional_objects")]
    pub geo_blocked: Option<Vec<CountryEntry>>,
    pub geo_mode: String,
    #[serde(deserialize_with = "wire::null_as_default")]
    pub geo_allowed: Vec<String>,
    pub geo_allow_acknowledged: bool,
    #[serde(deserialize_with = "wire::optional_objects")]
    pub port_policies: Option<Vec<PortPolicy>>,
    #[serde(deserialize_with = "wire::optional_object")]
    pub port_policy_config: Option<PortPolicyConfig>,
    #[serde(deserialize_with = "wire::optional_objects")]
    pub egress_blocklist: Option<Vec<BlocklistEntry>>,
    /// The owner of the trace pipeline applies this part, not the firewall.
    #[serde(deserialize_with = "wire::optional_object")]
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

    #[test]
    fn a_struct_is_not_read_from_an_array() {
        for text in [
            r#"{"config":[]}"#,
            r#"{"config":{"global":[]}}"#,
            r#"{"config":{"rate":[1000,5]}}"#,
            r#"{"port_policy_config":[true,"deny","allow"]}"#,
            r#"{"trace_config":[]}"#,
            r#"{"blocklist":[["192.0.2.1"]]}"#,
            r#"{"allowlist_scoped":[["192.0.2.1"]]}"#,
            r#"{"geo_blocked":[["ID",true]]}"#,
            r#"{"port_policies":[[22]]}"#,
        ] {
            assert!(
                serde_json::from_str::<DesiredState>(text).is_err(),
                "{text}"
            );
        }
    }

    #[test]
    fn null_leaves_a_part_out() {
        let state: DesiredState = serde_json::from_str(
            r#"{"config":null,"port_policy_config":null,"trace_config":null,"allowlist":null}"#,
        )
        .unwrap();
        assert_eq!(state, DesiredState::default());
        let state: DesiredState = serde_json::from_str(r#"{"config":{"global":null}}"#).unwrap();
        assert_eq!(state.config, Some(FullConfig::default()));
    }
}

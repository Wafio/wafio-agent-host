mod local;
mod rules;

use serde::Deserialize;
use serde_json::{Map, Value, json};
use wafio_host_golden::{assert_matches, load};

use super::*;

fn now() -> Timestamp {
    "2026-01-02T03:04:05Z".parse().unwrap()
}

/// A host that enforces everything and where no sshd listener was found.
fn host() -> HostFacts {
    HostFacts {
        features: FeatureSet {
            lockout_exemptions: true,
            geo_allow: true,
            allowlist_ports: true,
            egress_ipv6: true,
            other_protocols: true,
            control_plane_egress: true,
        },
        now: now(),
        ..HostFacts::default()
    }
}

fn sshd_on(ports: &[u16]) -> HostFacts {
    HostFacts {
        ssh_ports: ports.to_vec(),
        ssh_ports_known: !ports.is_empty(),
        ..host()
    }
}

fn state(value: Value) -> DesiredState {
    serde_json::from_value(value).unwrap()
}

/// The warning codes of an accepted state, or the code of the first refusal.
fn verdict(value: Value, host: &HostFacts) -> Result<Vec<&'static str>, &'static str> {
    match check_lockout(&state(value), host) {
        Ok(warnings) => Ok(warnings.iter().map(|w| w.code.as_str()).collect()),
        Err(refusals) => Err(refusals[0].code.as_str()),
    }
}

#[test]
fn objects_without_port_scopes_leave_entries_with_ports_out_of_every_check() {
    let mut old = host();
    old.features.allowlist_ports = false;
    let scoped = |ip: &str| json!({"ip": ip, "ports": [{"proto": "tcp", "from": 22}]});
    for key in ["allowlist", "allowlist_scoped"] {
        for ip in ["0.0.0.0/0", "nonsense"] {
            let mut value = json!({});
            value[key] = json!([scoped(ip)]);
            assert_eq!(verdict(value.clone(), &old), Ok(vec![]), "{key} {ip}");
            assert!(verdict(value, &host()).is_err(), "{key} {ip}");
        }
    }
}

/// The agent does not write it.
#[test]
fn a_scoped_key_entry_without_ports_is_no_way_in() {
    let value = json!({
        "config": {"global": {"enable_conntrack": true}},
        "blocklist": [{"ip": "0.0.0.0/0"}],
        "allowlist_scoped": [{"ip": "198.51.100.0/24"}],
    });
    assert_eq!(
        verdict(value, &host()),
        Err("WILDCARD_BLOCK_NEEDS_ALLOWLIST")
    );
}

#[test]
fn a_rule_that_expires_now_has_left_its_slot() {
    let value = json!({
        "config": {"global": {"enable_conntrack": true}},
        "port_policy_config": {"enabled": true, "default_ingress": "deny"},
        "port_policies": [
            {"port": 22, "direction": "both", "action": "allow"},
            {"port": 22, "proto": "tcp", "action": "drop", "expires_at": "2026-01-02T03:04:05Z"},
        ],
    });
    assert_eq!(verdict(value, &sshd_on(&[22])), Ok(vec![]));
}

#[test]
fn an_empty_list_of_ssh_ports_alone_says_that_22_is_assumed() {
    let facts = HostFacts {
        ssh_ports: vec![2222],
        ssh_ports_known: false,
        ..host()
    };
    let value = json!({
        "config": {"global": {"enable_conntrack": true}},
        "port_policy_config": {"enabled": true, "default_ingress": "deny"},
    });
    let refusals = check_lockout(&state(value), &facts).unwrap_err();
    assert!(refusals[0].detail.contains("for 2222/tcp that"));
    assert!(!refusals[0].detail.contains("assumed"));
}

#[test]
fn the_geo_warning_names_five_countries_and_counts_the_rest() {
    let value = json!({
        "config": {"global": {"enable_conntrack": true, "enable_geoblock": true}},
        "geo_mode": "allow", "geo_allowed": ["ID", "SG", "MY", "TH", "VN", "PH"], "geo_allow_acknowledged": true,
    });
    let warnings = check_lockout(&state(value), &host()).unwrap();
    let active = warnings
        .iter()
        .find(|warning| warning.code == GuardCode::GeoAllowActive)
        .unwrap();
    assert!(
        active
            .detail
            .contains("outside ID, SG, MY, TH, VN and 1 more (and"),
        "{}",
        active.detail
    );
}

#[derive(Deserialize)]
struct Golden {
    name: String,
    now: Timestamp,
    state: DesiredState,
    host: GoldenHost,
    expected: Value,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct GoldenHost {
    ssh_ports: Vec<u16>,
    control_plane_port: u16,
    control_plane_unpinned: bool,
    exemptions: bool,
    allowlist_ports_unsupported: bool,
}

#[test]
fn golden_states() {
    for case in load::<Vec<Golden>>("guard") {
        let mut facts = HostFacts {
            control_plane_port: case.host.control_plane_port,
            control_plane_unpinned: case.host.control_plane_unpinned,
            now: case.now,
            ..sshd_on(&case.host.ssh_ports)
        };
        facts.features.lockout_exemptions = case.host.exemptions;
        facts.features.allowlist_ports = !case.host.allowlist_ports_unsupported;
        let mut actual = Map::new();
        match check_lockout(&case.state, &facts) {
            Ok(warnings) if warnings.is_empty() => {}
            Ok(warnings) => {
                actual.insert("warnings".into(), json!(warnings));
            }
            Err(refusals) => {
                actual.insert("code".into(), json!(refusals[0].code));
                actual.insert("error".into(), json!(refusals[0].detail));
            }
        }
        facts.features.lockout_exemptions = false;
        let needs = check_lockout(&case.state, &facts).is_err_and(|refusals| {
            refusals
                .iter()
                .any(|r| r.code == GuardCode::DataplaneOutdated)
        });
        actual.insert("needs_exemptions".into(), needs.into());
        assert_matches(&case.name, &case.expected, &actual);
    }
}

#[derive(Deserialize)]
struct GoldenCode {
    code: String,
    message: String,
}

/// One refusal of each kind the model words itself.
fn every_refusal() -> Vec<GuardFinding> {
    let expiring = |ip: &str| json!({"ip": ip, "expires_at": "2026-01-02T04:04:05Z"});
    let deep: Vec<Value> = ["10.0.0.1", "10.0.0.0/31", "10.0.0.0/30", "10.0.0.0/29"]
        .map(expiring)
        .into_iter()
        .chain([json!({"ip": "10.0.0.0/8"})])
        .collect();
    let nine: Vec<Value> = (0..9)
        .map(|i| json!({"proto": "tcp", "from": 1000 + i * 2}))
        .collect();
    let scoped = |ip: &str, ports: Value| json!({"allowlist": [{"ip": ip, "ports": ports}]});
    let ssh = json!([{"proto": "tcp", "from": 22}]);
    let states = [
        json!({"port_policy_config": {"enabled": true, "default_ingress": "deny"}}),
        json!({"port_policy_config": {"enabled": true, "default_egress": "deny"}}),
        json!({"blocklist": [{"ip": "0.0.0.0/0"}]}),
        json!({"egress_blocklist": [{"ip": "0.0.0.0/1"}]}),
        json!({"port_policies": [{"port": 0, "action": "allow"}]}),
        json!({"port_policy_config": {"other_protocols_egress": "drop"}}),
        json!({"port_policy_config": {"control_plane_egress": "root"}}),
        json!({"blocklist": [{"ip": "nonsense"}]}),
        json!({"allowlist": deep}),
        json!({"blocklist": deep}),
        scoped("0.0.0.0/0", ssh),
        scoped("192.0.2.1", json!(nine)),
        scoped("192.0.2.1", json!([{"proto": "icmp", "from": 1}])),
        json!({"geo_mode": "deny"}),
        json!({"geo_allowed": ["IDN"]}),
        json!({"geo_mode": "allow"}),
    ];
    let unpinned = HostFacts {
        control_plane_unpinned: true,
        ..host()
    };
    let old = HostFacts {
        features: FeatureSet::default(),
        ..host()
    };
    let egress_deny = json!({"port_policy_config": {"enabled": true, "default_egress": "deny"}});
    let mut found: Vec<GuardFinding> = states
        .into_iter()
        .map(|value| (value, host()))
        .chain([(egress_deny.clone(), unpinned), (egress_deny, old.clone())])
        .flat_map(|(value, facts)| check_lockout(&state(value), &facts).err().unwrap())
        .collect();
    let scoped_add = ListChange::AddAllowed(vec![crate::firewall::IpEntry {
        ip: "192.0.2.1".into(),
        ttl_ms: 0,
        ports: vec![crate::firewall::PortScope {
            proto: "tcp".into(),
            from: 22,
            to: 0,
        }],
    }]);
    found.push(check_local_change(&scoped_add, &DesiredState::default(), &old).unwrap_err());
    let full: Vec<_> = (0..=8192)
        .map(|i| crate::firewall::BlocklistEntry {
            ip: format!("2001:db8:{i:x}::/48"),
            ..Default::default()
        })
        .collect();
    found.push(crate::firewall::check_egress_capacity(&full).unwrap_err());
    found.push(
        crate::firewall::geo_ranges_fit(crate::ip::tests::spread("10.0.0.0/32", 262_145, 2))
            .unwrap_err(),
    );
    found
}

#[test]
fn golden_codes_and_base_texts() {
    let found = every_refusal();
    for golden in load::<Vec<GoldenCode>>("codes") {
        // Only the control plane refuses a state for this one.
        if golden.code == "PORT_POLICIES_FULL" {
            continue;
        }
        // These are worded where the maps are written and the GeoIP data is read.
        let agent_only = [
            GuardCode::IpListBatch,
            GuardCode::GeoAllowUnsupported,
            GuardCode::GeoAllowNoDataset,
            GuardCode::GeoAllowNoRanges,
        ];
        let known = agent_only.iter().any(|c| c.as_str() == golden.code)
            || found
                .iter()
                .any(|f| f.code.as_str() == golden.code && f.detail.contains(&golden.message));
        assert!(known, "{}: {}", golden.code, golden.message);
    }
}

#[derive(Deserialize)]
struct Table {
    name: String,
    expected: Value,
}

#[test]
fn golden_warning_codes_and_default_ports() {
    use GuardCode::*;
    for table in load::<Vec<Table>>("tables") {
        let actual = match table.name.as_str() {
            "warning_codes" => json!([
                EgressControlPlaneRuleMissing,
                EgressDnsRuleMissing,
                EgressWildcardBlock,
                SshPortAssumed,
                GeoAllowActive,
                GeoAllowNoEscape,
            ]),
            "default_ports" => {
                json!({"ssh": DEFAULT_SSH_PORT, "control_plane": DEFAULT_CONTROL_PLANE_PORT})
            }
            _ => continue,
        };
        assert_matches(&table.name, &table.expected, &actual);
    }
}

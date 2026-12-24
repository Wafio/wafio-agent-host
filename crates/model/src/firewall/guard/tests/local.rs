//! Changes made on the host are judged by the state they leave behind.

use serde_json::{Value, json};

use super::{host, sshd_on, state};
use crate::firewall::{
    FullConfig, GlobalConfig, HostFacts, IpEntry, ListChange, PortPolicy, PortPolicyConfig,
    PortPolicyKey, PortScope, check_local_change,
};

fn conntrack(on: bool) -> ListChange {
    ListChange::SetConfig(FullConfig {
        global: GlobalConfig {
            enable_conntrack: on,
            ..GlobalConfig::default()
        },
        ..FullConfig::default()
    })
}

fn defaults(ingress: &str, egress: &str) -> ListChange {
    ListChange::SetPortPolicyConfig(PortPolicyConfig {
        enabled: true,
        default_ingress: ingress.into(),
        default_egress: egress.into(),
        ..PortPolicyConfig::default()
    })
}

fn rule(action: &str, ttl_ms: i64) -> PortPolicy {
    PortPolicy {
        port: 22,
        proto: "tcp".into(),
        direction: "ingress".into(),
        action: action.into(),
        ttl_ms,
        ..PortPolicy::default()
    }
}

fn upsert(rules: &[PortPolicy]) -> ListChange {
    ListChange::UpsertPortPolicies(rules.to_vec())
}

fn remove_rule(proto: &str) -> ListChange {
    ListChange::RemovePortPolicy(PortPolicyKey {
        port: 22,
        proto: proto.into(),
        direction: "ingress".into(),
    })
}

fn entry(ip: &str, ttl_ms: i64, ports: &[i64]) -> IpEntry {
    let ports = ports
        .iter()
        .map(|&from| PortScope {
            proto: "tcp".into(),
            from,
            to: 0,
        })
        .collect();
    IpEntry {
        ip: ip.into(),
        ttl_ms,
        ports,
    }
}

/// Conntrack on, nothing filtered.
fn open(more: Value) -> Value {
    let mut value = json!({"config": {"global": {"enable_conntrack": true}}});
    for (key, part) in more.as_object().unwrap() {
        value[key] = part.clone();
    }
    value
}

fn deny_all() -> Value {
    open(json!({
        "port_policy_config": {"enabled": true, "default_ingress": "deny", "default_egress": "allow"},
        "port_policies": [{"port": 22, "proto": "tcp", "direction": "ingress", "action": "allow"}],
    }))
}

fn wildcard(allow: &str) -> Value {
    open(json!({"blocklist": [{"ip": "0.0.0.0/0"}], "allowlist": [{"ip": allow}]}))
}

fn outcome(change: &ListChange, before: Value, facts: &HostFacts) -> Result<(), &'static str> {
    check_local_change(change, &state(before), facts)
        .map(drop)
        .map_err(|finding| finding.code.as_str())
}

#[test]
fn a_change_to_the_port_policy_is_judged_with_the_rules_it_leaves() {
    let off = open(json!({}));
    let mut no_conntrack_with_rule = deny_all();
    no_conntrack_with_rule["config"]["global"]["enable_conntrack"] = json!(false);
    no_conntrack_with_rule["port_policy_config"]["enabled"] = json!(false);
    let cases = [
        (
            defaults("deny", "allow"),
            off.clone(),
            Err("SSH_ALLOW_REQUIRED"),
        ),
        (
            defaults("deny", "allow"),
            no_conntrack_with_rule,
            Err("CONNTRACK_REQUIRED"),
        ),
        (conntrack(false), deny_all(), Err("CONNTRACK_REQUIRED")),
        (conntrack(false), off.clone(), Ok(())),
        (remove_rule("tcp"), deny_all(), Err("SSH_ALLOW_REQUIRED")),
        (remove_rule("udp"), deny_all(), Ok(())),
        (
            upsert(&[rule("drop", 0)]),
            deny_all(),
            Err("SSH_ALLOW_REQUIRED"),
        ),
        (
            upsert(&[rule("allow", 1000)]),
            deny_all(),
            Err("SSH_ALLOW_REQUIRED"),
        ),
        (
            upsert(&[rule("drop", 0), rule("allow", 0)]),
            deny_all(),
            Ok(()),
        ),
        (
            upsert(&[rule("allow", 0), rule("drop", 0)]),
            deny_all(),
            Err("SSH_ALLOW_REQUIRED"),
        ),
        (upsert(&[rule("Allow", 0)]), off, Err("PORT_POLICY_INVALID")),
    ];
    for (change, before, expected) in cases {
        assert_eq!(outcome(&change, before, &host()), expected, "{change:?}");
    }
    let moved = sshd_on(&[2222]);
    let mut not_yet = deny_all();
    not_yet["port_policy_config"]["enabled"] = json!(false);
    assert_eq!(
        outcome(&defaults("deny", "allow"), not_yet, &moved),
        Err("SSH_ALLOW_REQUIRED")
    );
}

#[test]
fn a_change_to_the_lists_must_leave_the_way_in_open() {
    let blocked = |ip: &str| ListChange::AddBlocked(vec![entry(ip, 0, &[])]);
    let egress = |ip: &str| ListChange::AddEgressBlocked(vec![entry(ip, 0, &[])]);
    let allow = |ip: &str, ttl_ms: i64| ListChange::AddAllowed(vec![entry(ip, ttl_ms, &[])]);
    let disallow = |ip: &str| ListChange::RemoveAllowed(vec![entry(ip, 0, &[])]);
    let halves = json!({
        "blocklist": [{"ip": "0.0.0.0/1"}, {"ip": "128.0.0.0/1"}], "allowlist": [{"ip": "203.0.113.7"}],
    });
    let needs = Err("WILDCARD_BLOCK_NEEDS_ALLOWLIST");
    let cases = [
        (blocked("0.0.0.0/0"), open(json!({})), needs),
        (
            blocked("0.0.0.0/0"),
            open(json!({"allowlist": [{"ip": "203.0.113.7"}]})),
            Ok(()),
        ),
        (disallow("203.0.113.7"), wildcard("203.0.113.7"), needs),
        // A removal in another spelling of the prefix still removes it.
        (
            disallow("203.0.113.9/24"),
            wildcard("203.0.113.0/24"),
            needs,
        ),
        (disallow("198.51.100.7"), wildcard("203.0.113.7"), Ok(())),
        // Adding the way in again with a TTL turns it into one that closes.
        (
            allow("203.0.113.7/32", 60_000),
            wildcard("203.0.113.7"),
            needs,
        ),
        (
            allow("198.51.100.0/24", 60_000),
            wildcard("203.0.113.7"),
            Ok(()),
        ),
        // Half a family blocked in two writes needs the same way in.
        (
            blocked("64.0.0.0/2"),
            open(json!({"blocklist": [{"ip": "0.0.0.0/2"}]})),
            needs,
        ),
        (
            egress("64.0.0.0/2"),
            open(json!({"egress_blocklist": [{"ip": "0.0.0.0/2"}]})),
            Err("EGRESS_BLOCK_TOO_BROAD"),
        ),
        (disallow("203.0.113.7"), open(halves), needs),
        (allow("nonsense", 0), open(json!({})), Err("INVALID_IP")),
        (blocked("nonsense"), open(json!({})), Err("INVALID_IP")),
    ];
    for (change, before, expected) in cases {
        assert_eq!(outcome(&change, before, &host()), expected, "{change:?}");
    }
    let mut old = host();
    old.features.lockout_exemptions = false;
    let listed = open(json!({"allowlist": [{"ip": "203.0.113.7"}]}));
    assert_eq!(
        outcome(&blocked("0.0.0.0/0"), listed, &old),
        Err("FIREWALL_DATAPLANE_OUTDATED")
    );
    assert_eq!(
        outcome(&defaults("allow", "deny"), open(json!({})), &old),
        Err("FIREWALL_DATAPLANE_OUTDATED")
    );
    let mut untracked = open(json!({}));
    untracked["config"]["global"]["enable_conntrack"] = json!(false);
    assert_eq!(
        outcome(&egress("::/0"), untracked, &host()),
        Err("CONNTRACK_REQUIRED")
    );
}

#[test]
fn narrowing_the_ports_of_the_way_in_is_refused_when_ssh_falls_outside() {
    let add = |ip: &str, ports: &[i64]| ListChange::AddAllowed(vec![entry(ip, 0, ports)]);
    let facts = sshd_on(&[22]);
    let needs = Err("WILDCARD_BLOCK_NEEDS_ALLOWLIST");
    // The live entry may arrive under either allowlist key.
    let mut scoped = open(json!({"blocklist": [{"ip": "0.0.0.0/0"}]}));
    scoped["allowlist_scoped"] =
        json!([{"ip": "198.51.100.7", "ports": [{"proto": "tcp", "from": 22}]}]);
    for before in [wildcard("198.51.100.7"), scoped] {
        assert_eq!(
            outcome(&add("198.51.100.7", &[5432]), before.clone(), &facts),
            needs
        );
        assert_eq!(
            outcome(&add("198.51.100.7", &[22, 5432]), before.clone(), &facts),
            Ok(())
        );
        assert_eq!(
            outcome(&add("0.0.0.0/0", &[22]), before, &facts),
            Err("ALLOWLIST_WILDCARD_SCOPED")
        );
    }
    let mut without_scopes = facts;
    without_scopes.features.allowlist_ports = false;
    let before = wildcard("198.51.100.7");
    assert_eq!(
        outcome(&add("203.0.113.1", &[22]), before, &without_scopes),
        Err("ALLOWLIST_PORTS_UNSUPPORTED")
    );
}

#[test]
fn a_change_counts_the_scoped_entries_the_agent_writes() {
    let before = |scoped: Value| {
        open(json!({"blocklist": [{"ip": "0.0.0.0/0"}], "allowlist_scoped": [scoped]}))
    };
    let unrelated = ListChange::AddAllowed(vec![entry("192.0.2.1", 60_000, &[])]);
    let ssh = json!({"ip": "198.51.100.7", "ports": [{"proto": "tcp", "from": 22}]});
    assert_eq!(outcome(&unrelated, before(ssh), &host()), Ok(()));
    let portless = json!({"ip": "198.51.100.7"});
    assert_eq!(
        outcome(&unrelated, before(portless), &host()),
        Err("WILDCARD_BLOCK_NEEDS_ALLOWLIST")
    );
}

#[test]
fn an_entry_stays_until_each_of_its_prefixes_is_removed() {
    let disallow =
        |ips: &[&str]| ListChange::RemoveAllowed(ips.iter().map(|ip| entry(ip, 0, &[])).collect());
    // 203.0.113.0/31 and 203.0.113.2.
    let before = || wildcard("203.0.113.0-203.0.113.2");
    assert_eq!(
        outcome(&disallow(&["203.0.113.2"]), before(), &host()),
        Ok(())
    );
    assert_eq!(
        outcome(
            &disallow(&["203.0.113.0/31", "203.0.113.2"]),
            before(),
            &host()
        ),
        Err("WILDCARD_BLOCK_NEEDS_ALLOWLIST")
    );
}

#[test]
fn a_live_entry_that_cannot_be_judged_refuses_the_change() {
    let before = open(json!({
        "allowlist": [{"ip": "203.0.113.1", "ports": [{"proto": "none", "from": 0}]}],
    }));
    let add = ListChange::AddAllowed(vec![entry("192.0.2.1", 0, &[])]);
    assert_eq!(outcome(&add, before, &host()), Err("INVALID_PORTS"));
}

#[test]
fn a_change_cannot_take_conntrack_from_a_live_geo_allow_mode() {
    let before = json!({
        "config": {"global": {"enable_conntrack": true, "enable_geoblock": true}},
        "geo_mode": "allow", "geo_allowed": ["ID"],
    });
    let keep = |conntrack: bool| {
        ListChange::SetConfig(FullConfig {
            global: GlobalConfig {
                enable_conntrack: conntrack,
                enable_geoblock: true,
                ..GlobalConfig::default()
            },
            ..FullConfig::default()
        })
    };
    assert_eq!(
        outcome(&keep(false), before.clone(), &host()),
        Err("CONNTRACK_REQUIRED")
    );
    // The live mode was acknowledged when it was applied.
    assert_eq!(outcome(&keep(true), before, &host()), Ok(()));
}

#[test]
fn a_block_with_an_outsized_or_negative_ttl_is_judged_as_live() {
    for ttl_ms in [i64::MAX, -1] {
        let change = ListChange::AddBlocked(vec![entry("0.0.0.0/0", ttl_ms, &[])]);
        let refused = outcome(&change, open(json!({})), &host());
        assert_eq!(refused, Err("WILDCARD_BLOCK_NEEDS_ALLOWLIST"), "{ttl_ms}");
    }
    let change = upsert(&[rule("drop", i64::MAX)]);
    assert_eq!(
        outcome(&change, deny_all(), &host()),
        Err("SSH_ALLOW_REQUIRED")
    );
}

#[test]
fn an_unblock_a_ban_and_the_countries_are_not_judged() {
    let locked = json!({"port_policy_config": {"enabled": true, "default_ingress": "deny"}});
    for change in [
        ListChange::RemoveBlocked(vec![entry("192.0.2.1", 0, &[])]),
        ListChange::RemoveEgressBlocked(vec![entry("192.0.2.1", 0, &[])]),
        ListChange::Jail(vec![entry("192.0.2.1", 1000, &[])]),
        ListChange::SetCountries(Vec::new()),
    ] {
        assert_eq!(
            outcome(&change, locked.clone(), &host()),
            Ok(()),
            "{change:?}"
        );
    }
}

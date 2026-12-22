//! Each code on a state that passes and on one that differs from it as little as possible, and the dataplane's
//! match order.

use serde_json::{Value, json};

use super::{host, now, sshd_on, verdict};
use crate::firewall::{HostFacts, check_lockout};

const LATER: &str = "2026-01-02T04:04:05Z";
const EARLIER: &str = "2026-01-02T02:04:05Z";

fn rule(port: u16, proto: &str, direction: &str, action: &str) -> Value {
    json!({"port": port, "proto": proto, "direction": direction, "action": action, "ttl_ms": 0, "expires_at": ""})
}

fn ssh_allow() -> Value {
    rule(22, "tcp", "ingress", "allow")
}

/// Conntrack on, port policies on with these defaults.
fn policy(ingress: &str, egress: &str, rules: Value) -> Value {
    json!({
        "config": {"global": {"enable_conntrack": true}},
        "port_policy_config": {"enabled": true, "default_ingress": ingress, "default_egress": egress},
        "port_policies": rules,
    })
}

fn geo_allow() -> Value {
    json!({
        "config": {"global": {"enable_conntrack": true, "enable_geoblock": true, "monitor_only": false}},
        "geo_mode": "allow", "geo_allowed": ["ID"], "geo_allow_acknowledged": true,
        "allowlist": [{"ip": "198.51.100.7", "ports": []}],
    })
}

fn expiring(ip: &str) -> Value {
    json!({"ip": ip, "expires_at": LATER})
}

fn nested(list: &str) -> Value {
    let entries = [
        expiring("10.0.0.1"),
        expiring("10.0.0.0/31"),
        expiring("10.0.0.0/30"),
        json!({"ip": "10.0.0.0/29"}),
        json!({"ip": "10.0.0.0/8"}),
    ];
    json!({ list: entries })
}

fn scopes(ip: &str, ports: Value) -> Value {
    json!({"allowlist": [{"ip": ip, "ports": ports}]})
}

fn ports(count: i64) -> Value {
    (0..count)
        .map(|i| json!({"proto": "tcp", "from": 1000 + i * 2}))
        .collect()
}

/// The accepted state with the value at `pointer` replaced.
fn with(accepted: &Value, pointer: &str, value: Value) -> Value {
    let mut changed = accepted.clone();
    *changed.pointer_mut(pointer).unwrap() = value;
    changed
}

#[test]
fn each_refusal_is_one_change_from_an_accepted_state() {
    let ingress = policy("deny", "allow", json!([ssh_allow()]));
    let dns = policy("allow", "deny", json!([rule(53, "udp", "egress", "allow")]));
    let wildcard = json!({
        "config": {"global": {"enable_conntrack": true}},
        "blocklist": [{"ip": "0.0.0.0/0"}], "allowlist": [{"ip": "203.0.113.7"}],
    });
    let egress = json!({"egress_blocklist": [{"ip": "0.0.0.0/2"}, {"ip": "64.0.0.0/3"}]});
    let geo = geo_allow();
    let conntrack = "/config/global/enable_conntrack";
    let cases: Vec<(&str, &Value, &str, Value)> = vec![
        ("CONNTRACK_REQUIRED", &ingress, conntrack, json!(false)),
        ("CONNTRACK_REQUIRED", &dns, conntrack, json!(false)),
        ("CONNTRACK_REQUIRED", &wildcard, conntrack, json!(false)),
        ("CONNTRACK_REQUIRED", &geo, conntrack, json!(false)),
        (
            "SSH_ALLOW_REQUIRED",
            &ingress,
            "/port_policies/0/port",
            json!(23),
        ),
        (
            "SSH_ALLOW_REQUIRED",
            &ingress,
            "/port_policies/0/ttl_ms",
            json!(1),
        ),
        (
            "WILDCARD_BLOCK_NEEDS_ALLOWLIST",
            &wildcard,
            "/allowlist/0/ip",
            json!("2001:db8::7"),
        ),
        (
            "EGRESS_BLOCK_TOO_BROAD",
            &egress,
            "/egress_blocklist/1/ip",
            json!("64.0.0.0/2"),
        ),
        (
            "PORT_POLICY_INVALID",
            &ingress,
            "/port_policies/0/action",
            json!("Allow"),
        ),
        (
            "INVALID_IP",
            &wildcard,
            "/allowlist/0/ip",
            json!("203.0.113.256"),
        ),
        ("GEO_MODE_INVALID", &geo, "/geo_mode", json!("deny")),
        ("GEO_COUNTRY_INVALID", &geo, "/geo_allowed/0", json!("IDN")),
        ("GEO_ALLOW_EMPTY", &geo, "/geo_allowed", json!([])),
        (
            "GEO_ALLOW_UNACKNOWLEDGED",
            &geo,
            "/geo_allow_acknowledged",
            json!(false),
        ),
    ];
    for (code, accepted, pointer, value) in cases {
        assert!(
            verdict(accepted.clone(), &host()).is_ok(),
            "{code}: {accepted}"
        );
        let changed = with(accepted, pointer, value);
        assert_eq!(verdict(changed.clone(), &host()), Err(code), "{changed}");
    }

    let pairs = [
        (
            "ALLOWLIST_NESTING_TOO_DEEP",
            nested("allowlist"),
            "/allowlist/3",
            expiring("10.0.0.0/29"),
        ),
        (
            "BLOCKLIST_NESTING_TOO_DEEP",
            nested("blocklist"),
            "/blocklist/3",
            expiring("10.0.0.0/29"),
        ),
        (
            "ALLOWLIST_WILDCARD_SCOPED",
            scopes("0.0.0.0/1", ports(1)),
            "/allowlist/0/ip",
            json!("0.0.0.0/0"),
        ),
        (
            "ALLOWLIST_PORTS_TOO_MANY",
            scopes("192.0.2.1", ports(8)),
            "/allowlist/0/ports",
            ports(9),
        ),
        (
            "INVALID_PORTS",
            scopes("192.0.2.1", ports(1)),
            "/allowlist/0/ports/0/from",
            json!(0),
        ),
    ];
    for (code, accepted, pointer, value) in pairs {
        assert!(
            verdict(accepted.clone(), &host()).is_ok(),
            "{code}: {accepted}"
        );
        let changed = with(&accepted, pointer, value);
        assert_eq!(verdict(changed.clone(), &host()), Err(code), "{changed}");
    }
}

#[test]
fn a_refusal_that_depends_on_the_host() {
    let egress = policy("allow", "deny", json!([rule(53, "tcp", "egress", "allow")]));
    assert!(verdict(egress.clone(), &host()).is_ok());
    let unpinned = HostFacts {
        control_plane_unpinned: true,
        ..host()
    };
    assert_eq!(
        verdict(egress.clone(), &unpinned),
        Err("CONTROL_PLANE_UNPINNED")
    );
    let mut old = host();
    old.features.lockout_exemptions = false;
    assert_eq!(verdict(egress, &old), Err("FIREWALL_DATAPLANE_OUTDATED"));
}

#[test]
fn each_warning_is_one_change_from_a_quiet_state() {
    let both = json!([
        rule(9090, "tcp", "egress", "allow"),
        rule(53, "udp", "egress", "allow")
    ]);
    let egress = policy("allow", "deny", both);
    let listed = json!({"egress_blocklist": [{"ip": "10.0.0.0/8"}]});
    let geo = geo_allow();
    let mut monitored = geo_allow();
    monitored["config"]["global"]["monitor_only"] = json!(true);
    let cases: Vec<(&str, &Value, &str, Value)> = vec![
        (
            "EGRESS_CONTROL_PLANE_RULE_MISSING",
            &egress,
            "/port_policies/0/port",
            json!(9091),
        ),
        (
            "EGRESS_DNS_RULE_MISSING",
            &egress,
            "/port_policies/1/proto",
            json!("tcp"),
        ),
        (
            "EGRESS_WILDCARD_BLOCK",
            &listed,
            "/egress_blocklist/0/ip",
            json!("::/0"),
        ),
        (
            "GEO_ALLOW_ACTIVE",
            &monitored,
            "/config/global/monitor_only",
            json!(false),
        ),
        ("GEO_ALLOW_NO_ESCAPE", &geo, "/allowlist/0/ports", ports(1)),
    ];
    for (code, quiet, pointer, value) in cases {
        let mut changed = with(quiet, pointer, value);
        // The wildcard block needs conntrack before it is accepted and warned about.
        changed["config"]["global"]["enable_conntrack"] = json!(true);
        let has = |value: Value| verdict(value, &sshd_on(&[22])).unwrap().contains(&code);
        assert!(!has(quiet.clone()), "{code}: {quiet}");
        assert!(has(changed.clone()), "{code}: {changed}");
    }
}

#[test]
fn the_ssh_port_must_stay_open_over_tcp() {
    let tcp = |direction: &str, action: &str| rule(22, "tcp", direction, action);
    let refused = [
        vec![],
        vec![rule(80, "udp", "ingress", "allow")],
        vec![rule(443, "tcp", "ingress", "allow")],
        vec![rule(22, "udp", "ingress", "allow")],
        vec![tcp("ingress", "drop")],
        vec![tcp("ingress", "log")],
        vec![tcp("egress", "allow")],
        // The exact protocol and direction are looked up first.
        vec![tcp("ingress", "drop"), rule(22, "any", "ingress", "allow")],
        vec![tcp("both", "drop"), rule(22, "any", "ingress", "allow")],
        // `any` and the empty text share a slot, and the rule written last wins it.
        vec![
            rule(22, "any", "ingress", "allow"),
            rule(22, "", "", "drop"),
        ],
        vec![tcp("ingress", "log"), rule(22, "any", "both", "allow")],
    ];
    let accepted = [
        vec![tcp("ingress", "allow")],
        vec![rule(22, "any", "both", "allow")],
        vec![rule(22, "", "", "allow")],
        vec![rule(22, "any", "ingress", "drop"), tcp("ingress", "allow")],
        vec![
            rule(22, "", "", "drop"),
            rule(22, "any", "ingress", "allow"),
        ],
    ];
    for rules in refused {
        let state = policy("deny", "allow", json!(rules));
        assert_eq!(
            verdict(state.clone(), &host()),
            Err("SSH_ALLOW_REQUIRED"),
            "{state}"
        );
    }
    for rules in accepted {
        let state = policy("deny", "allow", json!(rules));
        assert_eq!(
            verdict(state.clone(), &host()),
            Ok(vec!["SSH_PORT_ASSUMED"]),
            "{state}"
        );
    }
}

#[test]
fn a_rule_that_lapses_does_not_count_for_the_time_after() {
    let aged = |action: &str, ttl_ms: i64, expires_at: &str| json!({"port": 22, "proto": "tcp", "direction": "ingress", "action": action, "ttl_ms": ttl_ms, "expires_at": expires_at});
    let permanent = rule(22, "any", "both", "allow");
    let allowed =
        |rules: Vec<Value>| verdict(policy("deny", "allow", json!(rules)), &host()).is_ok();
    assert!(!allowed(vec![aged("allow", 60_000, "")]));
    assert!(!allowed(vec![aged("allow", 0, EARLIER)]));
    assert!(allowed(vec![aged("allow", 60_000, ""), permanent.clone()]));
    assert!(allowed(vec![aged("log", 60_000, ""), permanent.clone()]));
    assert!(!allowed(vec![aged("drop", 60_000, ""), permanent.clone()]));
    assert!(!allowed(vec![aged("drop", 0, LATER), permanent.clone()]));
    // An expired drop leaves its slot empty.
    assert!(allowed(vec![aged("drop", 0, EARLIER), permanent]));
}

#[test]
fn the_guarded_port_is_the_one_sshd_listens_on() {
    let only_22 = policy("deny", "allow", json!([ssh_allow()]));
    assert_eq!(verdict(only_22.clone(), &sshd_on(&[22])), Ok(vec![]));
    assert_eq!(
        verdict(only_22.clone(), &sshd_on(&[2222])),
        Err("SSH_ALLOW_REQUIRED")
    );
    // Either listener keeps SSH reachable.
    assert_eq!(verdict(only_22, &sshd_on(&[22, 2222])), Ok(vec![]));

    let refusal = |facts: &HostFacts| {
        let state = super::state(policy("deny", "allow", json!([])));
        check_lockout(&state, facts).unwrap_err()[0].detail.clone()
    };
    assert!(
        refusal(&sshd_on(&[2222, 22]))
            .ends_with("for 2222/tcp or 22/tcp that no other rule overrides")
    );
    assert!(
        refusal(&host())
            .ends_with("(no sshd listener was detected on the host, so 22/tcp is assumed)")
    );
}

#[test]
fn rule_fields_are_checked_while_the_policy_is_off() {
    for (field, value) in [
        ("action", json!("ALLOW")),
        ("action", json!("")),
        ("proto", json!("TCP")),
        ("proto", json!("icmp")),
        ("direction", json!("in")),
        ("port", json!(0)),
        ("ttl_ms", json!(-1)),
        ("expires_at", json!("tomorrow")),
    ] {
        let mut rule = ssh_allow();
        rule[field] = value;
        let state = json!({"port_policies": [rule]});
        assert_eq!(
            verdict(state.clone(), &host()),
            Err("PORT_POLICY_INVALID"),
            "{state}"
        );
    }
}

#[test]
fn every_spelling_of_a_wide_block_is_read_as_the_dataplane_stores_it() {
    let tracked = |key: &str, entries: &[&str]| {
        let entries: Vec<Value> = entries.iter().map(|ip| json!({"ip": ip})).collect();
        json!({"config": {"global": {"enable_conntrack": true}}, key: entries})
    };
    let whole = [
        "1.2.3.4/0",
        "0.0.0.0-255.255.255.255",
        "::ffff:0:0/96",
        "0::0/0",
    ];
    let half: [&[&str]; 4] = [
        &["0.0.0.0/1", "128.0.0.0/1"],
        &["0.0.0.1-255.255.255.255"],
        &["0.0.0.0/1"],
        &["::/1"],
    ];
    for block in whole.iter().map(std::slice::from_ref).chain(half) {
        let ingress = verdict(tracked("blocklist", block), &host());
        assert_eq!(ingress, Err("WILDCARD_BLOCK_NEEDS_ALLOWLIST"), "{block:?}");
    }
    for block in half {
        let egress = verdict(tracked("egress_blocklist", block), &host());
        assert_eq!(egress, Err("EGRESS_BLOCK_TOO_BROAD"), "{block:?}");
    }
    for spelling in whole {
        let egress = verdict(tracked("egress_blocklist", &[spelling]), &host());
        assert_eq!(egress, Ok(vec!["EGRESS_WILDCARD_BLOCK"]), "{spelling}");
    }
    let small = tracked("blocklist", &["224.0.0.0/4", "240.0.0.0/4", "10.0.0.0/8"]);
    assert_eq!(verdict(small, &host()), Ok(vec![]));
    let expired = json!({"blocklist": [{"ip": "0.0.0.0/0", "expires_at": now()}]});
    assert_eq!(verdict(expired, &host()), Ok(vec![]));
}

#[test]
fn the_way_in_past_a_wide_block_is_permanent_of_the_same_family_and_open_to_ssh() {
    let blocked = |allow: Value| {
        json!({
            "config": {"global": {"enable_conntrack": true}},
            "blocklist": [{"ip": "0.0.0.0/0"}], "allowlist": [allow],
        })
    };
    let scoped = |proto: &str, from: u16, to: u16| json!({"ip": "198.51.100.0/24", "ports": [{"proto": proto, "from": from, "to": to}]});
    let open = |allow: Value, sshd: &[u16]| verdict(blocked(allow), &sshd_on(sshd));
    let refused = Err("WILDCARD_BLOCK_NEEDS_ALLOWLIST");
    let cases = [
        (json!({"ip": "198.51.100.0/24"}), &[][..], Ok(vec![])),
        (json!({"ip": "::ffff:203.0.113.7"}), &[], Ok(vec![])),
        (json!({"ip": "::ffff:0.0.0.0/95"}), &[], refused.clone()),
        (expiring("198.51.100.7"), &[], refused.clone()),
        (scoped("tcp", 5432, 0), &[], refused.clone()),
        (scoped("udp", 22, 0), &[], refused.clone()),
        (scoped("tcp", 22, 0), &[], Ok(vec!["SSH_PORT_ASSUMED"])),
        (scoped("tcp", 22, 0), &[22], Ok(vec![])),
        (scoped("any", 1, 1024), &[22], Ok(vec![])),
        (scoped("tcp", 2222, 0), &[2222], Ok(vec![])),
        (scoped("tcp", 22, 0), &[2222], refused.clone()),
    ];
    for (allow, sshd, expected) in cases {
        assert_eq!(
            open(allow.clone(), sshd),
            expected,
            "{allow} with sshd on {sshd:?}"
        );
    }

    // The agent drops scoped entries it cannot enforce, so they keep nothing open.
    let mut without_scopes = sshd_on(&[22]);
    without_scopes.features.allowlist_ports = false;
    assert_eq!(
        verdict(blocked(scoped("tcp", 22, 0)), &without_scopes),
        refused
    );
    let mut both = blocked(scoped("tcp", 22, 0));
    both["allowlist"] = json!([scoped("tcp", 22, 0), {"ip": "203.0.113.9"}]);
    assert_eq!(verdict(both, &without_scopes), Ok(vec![]));
}

#[test]
fn the_assumed_port_is_warned_about_once() {
    let mut state = policy("deny", "allow", json!([ssh_allow()]));
    state["blocklist"] = json!([{"ip": "0.0.0.0/0"}]);
    state["allowlist"] =
        json!([{"ip": "198.51.100.0/24", "ports": [{"proto": "tcp", "from": 22}]}]);
    assert_eq!(verdict(state, &host()), Ok(vec!["SSH_PORT_ASSUMED"]));
}

#[test]
fn geo_allow_mode_asks_for_nothing_while_geo_filtering_is_off() {
    let off = json!({"config": {"global": {"enable_geoblock": false}}, "geo_mode": "allow"});
    assert_eq!(verdict(off, &host()), Ok(vec![]));
    let without_config =
        json!({"geo_mode": "allow", "geo_allowed": ["ID"], "geo_allow_acknowledged": true});
    assert_eq!(verdict(without_config, &host()), Err("CONNTRACK_REQUIRED"));
    // An object that predates the exemptions degrades geo alone, the rest of the state still applies.
    let mut old = host();
    old.features.lockout_exemptions = false;
    assert!(verdict(geo_allow(), &old).is_ok());
}

#[test]
fn a_long_country_list_is_cut_in_the_warning() {
    let mut state = geo_allow();
    state["geo_allowed"] = json!(["ID", " SG ", "MY", "TH", "VN", "PH", "AU"]);
    let warnings = check_lockout(&super::state(state), &host()).unwrap();
    assert!(
        warnings[0]
            .detail
            .contains("from outside ID, SG, MY, TH, VN and 2 more (")
    );
}

//! Changes made on the host: what is refused and what one bad entry does to the others.

use wafio_host_bpf::{
    abi,
    fake::{FakeMap, firewall_maps},
};
use wafio_host_model::firewall::{FeatureSet, FullConfig, GuardCode, PortPolicyConfig, PortScope};

use super::*;
use crate::test_support::{Watcher, dataplane, every_feature, host};

fn entry(ip: &str) -> IpEntry {
    IpEntry {
        ip: ip.to_owned(),
        ..IpEntry::default()
    }
}

fn scoped(ip: &str, port: i64) -> IpEntry {
    IpEntry {
        ports: vec![PortScope {
            proto: "tcp".to_owned(),
            from: port,
            to: port,
        }],
        ..entry(ip)
    }
}

fn rule(port: u16, action: &str) -> PortPolicy {
    PortPolicy {
        port,
        proto: "tcp".to_owned(),
        direction: "ingress".to_owned(),
        action: action.to_owned(),
        ..PortPolicy::default()
    }
}

fn apply_to(dataplane: &mut Dataplane, request: ListChange) -> Result<ListOutcome, LocalError> {
    change(dataplane, &host(), &request)
}

/// A dataplane with conntrack on, and nothing listed.
fn tracking() -> Dataplane {
    let mut dataplane = dataplane();
    config::write(&mut dataplane.maps, &FullConfig::startup()).unwrap();
    dataplane
}

#[test]
fn entries_that_cover_this_host_are_seen() {
    for (text, local) in [
        ("127.0.0.1", true),
        ("127.5.5.5", true),
        ("127.0.0.0/8", true),
        ("127.0.0.1/32", true),
        ("::1", true),
        ("::1/128", true),
        ("::ffff:127.0.0.1", true),
        ("0.0.0.0", true),
        ("0.0.0.0/8", true),
        ("::", true),
        (" 127.0.0.1 ", true),
        ("0.0.0.0/1", true),
        ("64.0.0.0/2", true),
        ("126.255.255.255-127.0.0.0", true),
        ("126.0.0.0-128.0.0.0", true),
        ("128.0.0.0/1", false),
        ("::/1", true),
        ("::/0", false),
        ("0.0.0.0/0", false),
        ("::0/0", false),
        ("0:0::/0", false),
        ("", false),
        ("203.0.113.7", false),
        ("203.0.113.0/24", false),
        ("2001:db8::7", false),
        ("10.0.0.5", false),
        ("not-an-ip", false),
    ] {
        assert_eq!(reaches_this_host(text), local, "{text}");
    }
}

#[test]
fn a_request_that_blocks_this_host_or_has_a_bad_ttl_writes_nothing() {
    let mut dataplane = tracking();
    let watcher = Watcher::default();
    watcher.watch(&mut dataplane.maps);
    let both = vec![entry("203.0.113.7"), entry("127.0.0.1")];
    for request in [ListChange::AddBlocked(both.clone()), ListChange::Jail(both)] {
        let refused = apply_to(&mut dataplane, request);
        assert!(matches!(refused, Err(LocalError::LocalAddress(_))));
    }
    for ttl_ms in [-1, i64::MAX / 1_000_000 + 1] {
        let timed = IpEntry {
            ttl_ms,
            ..entry("203.0.113.7")
        };
        let refused = apply_to(&mut dataplane, ListChange::AddBlocked(vec![timed]));
        assert!(matches!(refused, Err(LocalError::Invalid(_))), "{ttl_ms}");
    }
    assert!(watcher.log().is_empty());
}

#[test]
fn an_address_the_lockout_check_cannot_read_refuses_the_whole_request() {
    let mut dataplane = tracking();
    let watcher = Watcher::default();
    watcher.watch(&mut dataplane.maps);
    let entries = vec![entry("192.0.2.1"), entry("bad")];
    match apply_to(&mut dataplane, ListChange::AddBlocked(entries)) {
        Err(LocalError::Refused(finding)) => assert_eq!(finding.code, GuardCode::InvalidIp),
        other => panic!("{other:?}"),
    }
    assert!(watcher.log().is_empty());
}

#[test]
fn one_failed_entry_does_not_stop_the_others_and_a_full_map_is_said() {
    let mut dataplane = tracking();
    dataplane.maps.block4 = Some(FakeMap::new(1).boxed());
    let entries = vec![entry("192.0.2.1"), entry("192.0.2.2")];
    let outcome = apply_to(&mut dataplane, ListChange::AddBlocked(entries)).unwrap();
    assert_eq!((outcome.done, outcome.full), (1, true));
    assert_eq!(
        outcome.errors,
        ["192.0.2.2: IP list exceeds map capacity: blocklist map full, 192.0.2.2 not added"]
    );
    let removed = vec![entry("bad"), entry("192.0.2.1"), entry("192.0.2.9")];
    let outcome = apply_to(&mut dataplane, ListChange::RemoveBlocked(removed)).unwrap();
    assert_eq!(outcome.done, 1);
    assert_eq!(
        outcome.errors,
        [
            "bad: invalid IP list entry: invalid address \"bad\"",
            "192.0.2.9: key does not exist",
        ]
    );
}

#[test]
fn a_jail_entry_needs_a_ttl() {
    let mut dataplane = tracking();
    let timed = IpEntry {
        ttl_ms: 60_000,
        ..entry("192.0.2.2")
    };
    let request = ListChange::Jail(vec![entry("192.0.2.1"), timed]);
    let outcome = apply_to(&mut dataplane, request).unwrap();
    assert_eq!(outcome.done, 1);
    assert_eq!(outcome.errors, ["192.0.2.1: a jail entry needs ttl_ms"]);
}

#[test]
fn an_ipv6_egress_entry_needs_objects_that_filter_it() {
    let mut dataplane = tracking();
    let old = Host {
        features: FeatureSet {
            egress_ipv6: false,
            ..every_feature()
        },
        ..host()
    };
    let request = ListChange::AddEgressBlocked(vec![entry("2001:db8::1")]);
    let outcome = change(&mut dataplane, &old, &request).unwrap();
    assert_eq!(
        outcome.errors,
        ["2001:db8::1: IPv6 egress filtering unavailable on attached object"]
    );
}

#[test]
fn the_only_way_in_cannot_be_narrowed_away_under_a_wildcard_block() {
    let mut dataplane = tracking();
    let admin = ListChange::AddAllowed(vec![entry("198.51.100.7")]);
    assert_eq!(apply_to(&mut dataplane, admin).unwrap().done, 1);
    let everyone = ListChange::AddBlocked(vec![entry("0.0.0.0/0")]);
    assert_eq!(apply_to(&mut dataplane, everyone).unwrap().done, 1);

    let refused = |request| match change(&mut tracking_under_block(), &host(), &request) {
        Err(LocalError::Refused(finding)) => finding.code,
        other => panic!("{other:?}"),
    };
    let database_only = ListChange::AddAllowed(vec![scoped("198.51.100.7", 5432)]);
    assert_eq!(
        refused(database_only),
        GuardCode::WildcardBlockNeedsAllowlist
    );
    let removed = ListChange::RemoveAllowed(vec![entry("198.51.100.7")]);
    assert_eq!(refused(removed), GuardCode::WildcardBlockNeedsAllowlist);
    let ssh = ListChange::AddAllowed(vec![scoped("198.51.100.7", 22)]);
    assert_eq!(apply_to(&mut dataplane, ssh).unwrap().done, 1);
}

fn tracking_under_block() -> Dataplane {
    let mut dataplane = tracking();
    let admin = ListChange::AddAllowed(vec![entry("198.51.100.7")]);
    apply_to(&mut dataplane, admin).unwrap();
    let everyone = ListChange::AddBlocked(vec![entry("0.0.0.0/0")]);
    apply_to(&mut dataplane, everyone).unwrap();
    dataplane
}

#[test]
fn conntrack_stays_on_while_allow_mode_is_live() {
    let mut dataplane = tracking();
    dataplane.geo.mode = GeoMode::Allow;
    dataplane.geo.countries = vec!["ID".parse().unwrap()];
    let mut config = FullConfig::startup();
    config.global.enable_geoblock = true;
    apply_to(&mut dataplane, ListChange::SetConfig(config.clone())).unwrap();
    config.global.enable_conntrack = false;
    // A limit that is out of range too does not take the answer from the lockout.
    config.port_scan.max_unique_ports = 100_000;
    match apply_to(&mut dataplane, ListChange::SetConfig(config)) {
        Err(LocalError::Refused(finding)) => assert_eq!(finding.code, GuardCode::ConntrackRequired),
        other => panic!("{other:?}"),
    }
}

#[test]
fn countries_are_the_control_planes_while_allow_mode_is_on() {
    let mut dataplane = tracking();
    let countries = |code: &str, blocked| {
        ListChange::SetCountries(vec![CountryEntry {
            code: code.to_owned(),
            blocked,
        }])
    };
    assert_eq!(
        apply_to(&mut dataplane, countries("cn", true))
            .unwrap()
            .done,
        1
    );
    let absent = apply_to(&mut dataplane, countries("ID", false)).unwrap();
    assert_eq!(absent.errors, ["ID: key does not exist"]);
    let bad = apply_to(&mut dataplane, countries("IDN", true)).unwrap();
    assert_eq!(
        bad.errors,
        ["IDN: invalid country code (must be 2 letters)"]
    );
    assert_eq!(
        apply_to(&mut dataplane, countries("CN", false))
            .unwrap()
            .done,
        1
    );

    let allow = abi::GeoConfig {
        mode: abi::GEO_MODE_ALLOW,
        ..abi::GeoConfig::default()
    };
    dataplane
        .maps
        .geo_config
        .as_mut()
        .unwrap()
        .insert(&0, &allow)
        .unwrap();
    let refused = apply_to(&mut dataplane, countries("CN", true));
    assert!(matches!(refused, Err(LocalError::GeoAllowActive)));
}

#[test]
fn port_rules_pass_the_lockout_check_and_go_in_together() {
    let mut dataplane = tracking();
    let deny = PortPolicyConfig {
        enabled: true,
        default_ingress: "deny".to_owned(),
        default_egress: "allow".to_owned(),
        ..PortPolicyConfig::default()
    };
    let ssh = ListChange::UpsertPortPolicies(vec![rule(22, "drop"), rule(22, "allow")]);
    assert_eq!(apply_to(&mut dataplane, ssh).unwrap().done, 1);
    apply_to(&mut dataplane, ListChange::SetPortPolicyConfig(deny)).unwrap();

    let watcher = Watcher::default();
    watcher.watch(&mut dataplane.maps);
    let closes_ssh = ListChange::UpsertPortPolicies(vec![rule(22, "drop")]);
    assert!(matches!(
        apply_to(&mut dataplane, closes_ssh),
        Err(LocalError::Refused(_))
    ));
    let half_bad = ListChange::UpsertPortPolicies(vec![rule(80, "allow"), rule(81, "maybe")]);
    assert!(apply_to(&mut dataplane, half_bad).is_err());
    assert!(watcher.log().is_empty());
}

#[test]
fn removing_a_rule_that_is_not_there_is_said() {
    let mut dataplane = tracking();
    let key = |proto: &str| PortPolicyKey {
        port: 22,
        proto: proto.to_owned(),
        direction: "ingress".to_owned(),
    };
    let outcome = apply_to(&mut dataplane, ListChange::RemovePortPolicy(key("tcp"))).unwrap();
    assert_eq!(outcome.done, 0);
    assert_eq!(outcome.errors, ["22/tcp/ingress: key does not exist"]);
    let refused = apply_to(&mut dataplane, ListChange::RemovePortPolicy(key("sctp")));
    assert!(matches!(refused, Err(LocalError::Invalid(_))));
}

#[test]
fn objects_without_list_maps_still_take_a_config() {
    let mut maps = firewall_maps();
    maps.allow4 = None;
    maps.block4 = None;
    maps.egress_subnet4 = None;
    let mut dataplane = Dataplane::new(maps);
    let request = ListChange::SetConfig(FullConfig::startup());
    assert_eq!(apply_to(&mut dataplane, request).unwrap().done, 1);
}

#[test]
fn a_write_the_maps_refuse_is_told_from_a_read_that_failed() {
    let key = PortPolicyKey {
        port: 22,
        proto: "tcp".to_owned(),
        direction: "ingress".to_owned(),
    };
    for request in [
        ListChange::SetConfig(FullConfig::startup()),
        ListChange::SetPortPolicyConfig(PortPolicyConfig::default()),
        ListChange::RemovePortPolicy(key),
    ] {
        let mut dataplane = tracking();
        let watcher = Watcher::default();
        watcher.watch(&mut dataplane.maps);
        watcher.fail_after(0);
        let refused = apply_to(&mut dataplane, request);
        assert!(matches!(refused, Err(LocalError::Write(_))), "{refused:?}");
    }
}

//! A whole desired state: what it writes, what it refuses and what a failed write leaves.

use wafio_host_model::firewall::{
    AllowlistEntry, CountryEntry, FeatureSet, FullConfig, PortPolicy, PortPolicyConfig, PortScope,
};

use super::*;
use crate::{
    ranges::tests::database,
    snapshot,
    test_support::{Watcher, dataplane, every_feature, geo_dump, host, policy_dump},
};

/// What `Firewall::apply` does, on the dataplane of a test.
fn apply(
    dataplane: &mut Dataplane,
    host: &Host<'_>,
    state: &DesiredState,
    database: Option<&CountryDb>,
) -> Result<ApplyReport, ApplyError> {
    let countries = super::countries(host, state, database);
    super::apply(dataplane, host, state, countries)
}

fn allow(entries: &[&str]) -> Vec<AllowlistEntry> {
    entries
        .iter()
        .map(|&ip| AllowlistEntry {
            ip: ip.to_owned(),
            ..AllowlistEntry::default()
        })
        .collect()
}

fn block(entries: &[&str]) -> Vec<BlocklistEntry> {
    entries
        .iter()
        .map(|&ip| BlocklistEntry {
            ip: ip.to_owned(),
            ..BlocklistEntry::default()
        })
        .collect()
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

fn ingress_deny() -> PortPolicyConfig {
    PortPolicyConfig {
        enabled: true,
        default_ingress: "deny".to_owned(),
        default_egress: "allow".to_owned(),
        ..PortPolicyConfig::default()
    }
}

fn countries(codes: &[&str]) -> Vec<CountryEntry> {
    codes
        .iter()
        .map(|&code| CountryEntry {
            code: code.to_owned(),
            blocked: true,
        })
        .collect()
}

fn first() -> DesiredState {
    let mut config = FullConfig::startup();
    config.global.enable_geoblock = true;
    DesiredState {
        config: Some(config),
        allowlist: Some(allow(&["203.0.113.7"])),
        blocklist: Some(block(&["192.0.2.1", "2001:db8:bad::/48"])),
        egress_blocklist: Some(block(&["198.18.0.1", "198.19.0.0/16"])),
        port_policies: Some(vec![rule(22, "allow"), rule(3306, "drop")]),
        port_policy_config: Some(PortPolicyConfig::default()),
        geo_blocked: Some(countries(&["ID"])),
        ..DesiredState::default()
    }
}

fn second() -> DesiredState {
    let mut state = first();
    let config = state.config.as_mut().unwrap();
    config.global.monitor_only = false;
    config.rate.max_pps = 77;
    config.anomaly.detect_xmas = true;
    state.allowlist = Some(allow(&["198.51.100.10"]));
    state.blocklist = Some(block(&["192.0.2.2", "2001:db8:bad::/48"]));
    state.egress_blocklist = Some(block(&["198.18.0.2", "10.0.0.0/8"]));
    state.port_policies = Some(vec![rule(22, "allow"), rule(8443, "allow")]);
    state.port_policy_config = Some(ingress_deny());
    state.geo_blocked = Some(countries(&["SG"]));
    state
}

#[test]
fn a_state_is_written_to_every_map() {
    let (_directory, database) = database();
    let mut dataplane = dataplane();
    let report = apply(&mut dataplane, &host(), &first(), Some(&database)).unwrap();
    assert_eq!(report.geo_degraded, None);
    assert_eq!(dataplane.geo.ranges_v4, 1);
    let dump = policy_dump(&dataplane.maps).join("\n");
    for map in [
        "allow4: Some([\"",
        "block4: Some([\"",
        "block6: Some([\"",
        "egress_subnet4: Some([\"",
    ] {
        assert!(dump.contains(map), "{map} {dump}");
    }
    assert_eq!(
        dataplane
            .maps
            .config
            .get(&0)
            .unwrap()
            .unwrap()
            .enable_ratelimit,
        1
    );
}

/// Fails each write of the second state in turn: the previous policy is back after the restore, or, for a failed
/// country write, never left.
#[test]
fn a_failure_at_any_write_leaves_the_previous_policy_in_force() {
    let (_directory, database) = database();
    let previous = || {
        let mut dataplane = dataplane();
        apply(&mut dataplane, &host(), &first(), Some(&database)).unwrap();
        dataplane
    };
    let (mut refused, mut degraded) = (0, 0);
    for failing in 0.. {
        let mut dataplane = previous();
        let (policy, geo) = (policy_dump(&dataplane.maps), geo_dump(&dataplane.maps));
        let status = (dataplane.geo_degraded.clone(), dataplane.scoped_skipped);
        let saved = snapshot::capture(&mut dataplane).unwrap();
        let watcher = Watcher::default();
        watcher.watch(&mut dataplane.maps);
        watcher.fail_after(failing);
        match apply(&mut dataplane, &host(), &second(), Some(&database)) {
            Err(error) => {
                assert!(matches!(error, ApplyError::Map { .. }), "{error}");
                refused += 1;
                watcher.disarm();
                snapshot::restore(&mut dataplane, saved).unwrap();
                assert_eq!(policy_dump(&dataplane.maps), policy, "write {failing}");
                assert_eq!(geo_dump(&dataplane.maps), geo, "write {failing}");
                let restored = (dataplane.geo_degraded.clone(), dataplane.scoped_skipped);
                assert_eq!(restored, status, "write {failing}");
            }
            Ok(report) => {
                let Some(failure) = report.geo_degraded else {
                    break;
                };
                degraded += 1;
                assert_eq!(failure.state, geo_apply::KEPT);
                assert_eq!(geo_dump(&dataplane.maps), geo, "write {failing}");
            }
        }
    }
    assert!(refused > 8 && degraded > 2, "{refused} {degraded}");
}

#[test]
fn the_old_allowlist_entry_is_still_there_after_a_failed_apply() {
    let mut dataplane = dataplane();
    apply(&mut dataplane, &host(), &first(), None).unwrap();
    let watcher = Watcher::default();
    watcher.watch(&mut dataplane.maps);
    watcher.fail_after(6);
    apply(&mut dataplane, &host(), &second(), None).unwrap_err();
    let allow4 = dataplane.maps.allow4.as_ref().unwrap();
    let mut entries = Vec::new();
    allow4
        .for_each(&mut |key, _| entries.push(key.addr))
        .unwrap();
    assert!(entries.contains(&[203, 0, 113, 7]));
}

/// Applies `state` to fresh maps and checks that it is turned down without a write.
fn turned_down(host: &Host<'_>, state: &DesiredState) -> ApplyError {
    let mut dataplane = dataplane();
    let watcher = Watcher::default();
    watcher.watch(&mut dataplane.maps);
    let error = apply(&mut dataplane, host, state, None).unwrap_err();
    assert_eq!(watcher.log(), Vec::<String>::new(), "{error}");
    error
}

#[test]
fn a_state_that_would_lock_the_operator_out_writes_nothing() {
    let wildcard = DesiredState {
        config: Some(FullConfig::startup()),
        blocklist: Some(block(&["0.0.0.0/0"])),
        ..DesiredState::default()
    };
    assert!(matches!(
        turned_down(&host(), &wildcard),
        ApplyError::Refused(_)
    ));

    // The guard protects the port sshd listens on, not 22.
    let only_22 = DesiredState {
        config: Some(FullConfig::startup()),
        port_policies: Some(vec![rule(22, "allow")]),
        port_policy_config: Some(ingress_deny()),
        ..DesiredState::default()
    };
    let moved = Host {
        ssh_ports: vec![2222],
        ..host()
    };
    assert!(matches!(
        turned_down(&moved, &only_22),
        ApplyError::Refused(_)
    ));
    apply(&mut dataplane(), &host(), &only_22, None).unwrap();
}

#[test]
fn values_the_maps_cannot_hold_are_refused_before_any_write() {
    let mut window = first();
    window.config.as_mut().unwrap().rate.window_ms = 1;
    assert!(matches!(
        turned_down(&host(), &window),
        ApplyError::Invalid(_)
    ));

    let mut many = first();
    many.port_policies = Some((1..=4097).map(|port| rule(port, "drop")).collect());
    assert_eq!(
        turned_down(&host(), &many).to_string(),
        ApplyError::Invalid("port policy snapshot exceeds map capacity".to_owned()).to_string()
    );

    let v4_egress_only = Host {
        features: FeatureSet {
            egress_ipv6: false,
            ..every_feature()
        },
        ..host()
    };
    let mut v6 = first();
    v6.egress_blocklist = Some(block(&["2001:db8::1"]));
    assert!(matches!(
        turned_down(&v4_egress_only, &v6),
        ApplyError::Invalid(_)
    ));

    let no_hook = Host {
        egress_hook: false,
        ..host()
    };
    assert!(matches!(
        turned_down(&no_hook, &second()),
        ApplyError::Invalid(_)
    ));

    let mut bad_scope = first();
    bad_scope.allowlist_scoped = Some(vec![AllowlistEntry {
        ports: vec![PortScope {
            proto: "sctp".to_owned(),
            from: 22,
            to: 22,
        }],
        ..allow(&["203.0.113.8"]).remove(0)
    }]);
    assert!(matches!(
        turned_down(&host(), &bad_scope),
        ApplyError::Refused(_)
    ));

    let mut bad_action = first();
    bad_action.port_policies = Some(vec![rule(22, "reject")]);
    assert!(matches!(
        turned_down(&host(), &bad_action),
        ApplyError::Refused(_)
    ));
}

#[test]
fn objects_without_the_list_maps_refuse_lists() {
    let mut dataplane = dataplane();
    dataplane.maps.allow4 = None;
    let error = apply(&mut dataplane, &host(), &first(), None).unwrap_err();
    assert!(
        error.to_string().contains("predates prefix IP lists"),
        "{error}"
    );
}

#[test]
fn a_scoped_entry_the_objects_cannot_match_is_no_way_in() {
    let scoped = AllowlistEntry {
        ports: vec![PortScope {
            proto: "tcp".to_owned(),
            from: 22,
            to: 22,
        }],
        ..allow(&["203.0.113.7"]).remove(0)
    };
    let state = DesiredState {
        config: Some(FullConfig::startup()),
        allowlist_scoped: Some(vec![scoped]),
        blocklist: Some(block(&["0.0.0.0/0"])),
        ..DesiredState::default()
    };
    apply(&mut dataplane(), &host(), &state, None).unwrap();
    let old = Host {
        features: FeatureSet {
            allowlist_ports: false,
            ..every_feature()
        },
        ..host()
    };
    assert!(matches!(turned_down(&old, &state), ApplyError::Refused(_)));
}

#[test]
fn a_geo_policy_that_cannot_be_enforced_is_reported_until_one_can() {
    let (_directory, database) = database();
    let mut dataplane = dataplane();
    let report = apply(&mut dataplane, &host(), &first(), None).unwrap();
    assert_eq!(report.geo_degraded.unwrap().code, "GEO_DATASET_MISSING");
    assert!(dataplane.geo_degraded.is_some());
    let report = apply(&mut dataplane, &host(), &first(), Some(&database)).unwrap();
    assert_eq!(report.geo_degraded, None);
}

#[test]
fn an_empty_state_writes_nothing() {
    let mut dataplane = dataplane();
    let watcher = Watcher::default();
    watcher.watch(&mut dataplane.maps);
    apply(&mut dataplane, &host(), &DesiredState::default(), None).unwrap();
    assert_eq!(watcher.log(), Vec::<String>::new());
}

/// Only the country part is turned down; the rest of the state is applied.
#[test]
fn allow_mode_on_objects_without_it_does_not_refuse_the_state() {
    let old = Host {
        features: FeatureSet {
            geo_allow: false,
            ..every_feature()
        },
        ..host()
    };
    let state = DesiredState {
        geo_mode: "allow".to_owned(),
        geo_allowed: vec!["ID".to_owned()],
        geo_allow_acknowledged: true,
        ..first()
    };
    let mut dataplane = dataplane();
    let report = apply(&mut dataplane, &old, &state, None).unwrap();
    assert_eq!(report.geo_degraded.unwrap().code, "GEO_ALLOW_UNSUPPORTED");
    assert!(
        policy_dump(&dataplane.maps)
            .join("")
            .contains("block4: Some([\"")
    );
}

#[test]
fn a_failed_list_write_names_the_list_and_the_entry() {
    let mut dataplane = dataplane();
    let watcher = Watcher::default();
    watcher.watch(&mut dataplane.maps);
    // The four config maps come first, then the allowlist.
    watcher.fail_after(4);
    let error = apply(&mut dataplane, &host(), &first(), None).unwrap_err();
    assert_eq!(
        error.to_string(),
        "allowlist (IPv4): map: 203.0.113.7: write failed by the test"
    );
}

#[test]
fn the_configured_control_plane_port_counts_until_one_is_pinned() {
    let host = Host {
        control_plane_port: 9443,
        ..host()
    };
    let mut dataplane = dataplane();
    let unpinned = host.facts(&dataplane, Now::read().wall);
    assert_eq!(unpinned.control_plane_port, 9443);
    assert!(unpinned.control_plane_unpinned);
    dataplane.control_plane_port = 8443;
    let pinned = host.facts(&dataplane, Now::read().wall);
    assert_eq!(pinned.control_plane_port, 8443);
    assert!(!pinned.control_plane_unpinned);
}

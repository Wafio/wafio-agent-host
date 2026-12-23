use std::{net::SocketAddr, sync::Arc};

use serde::Deserialize;
use serde_json::{Value, json};
use wafio_host_golden::{Case, load};
use wafio_host_model::{Timestamp, firewall::PortPolicy};

use super::{
    agent,
    fake::{Call, Host},
    paths,
    record::put,
};
use crate::{PolicyOrigin, PolicySource, RestoreOutcome, TargetError, relax::relax_for_dns};

const DENY_EGRESS: &str = r#"{"config":{"global":{"enable_conntrack":true}},
    "port_policy_config":{"enabled":true,"default_ingress":"allow","default_egress":"deny"},
    "port_policies":[{"port":443,"proto":"tcp","direction":"egress","action":"allow"}]}"#;

fn endpoint(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

fn record_of(state: &str) -> String {
    format!(
        r#"{{"version":1,"generation":5,"saved_at":"2025-01-02T03:04:05Z","ebpf_state":{state}}}"#
    )
}

/// A host with a configured control plane that is not pinned yet.
fn unpinned_host() -> Arc<Host> {
    let host = Arc::new(Host::new());
    host.world().facts.control_plane_unpinned = true;
    host
}

/// The ports the state in force allows, in rule order.
fn allowed_ports(host: &Host) -> Vec<u16> {
    let rules: Vec<PortPolicy> = host
        .world()
        .in_force
        .clone()
        .unwrap()
        .port_policies
        .unwrap();
    rules.iter().map(|rule| rule.port).collect()
}

#[derive(Deserialize)]
struct RestoreInput {
    record: Option<String>,
    relaxed_source: Option<Value>,
    #[serde(default)]
    reapply: bool,
}

fn source_of(value: &Value) -> PolicySource {
    let text = |key: &str| value[key].as_str().unwrap_or_default().to_owned();
    PolicySource {
        source: match value["source"].as_str() {
            Some("saved") => PolicyOrigin::Saved,
            Some("live") => PolicyOrigin::Live,
            _ => PolicyOrigin::Default,
        },
        generation: text("generation"),
        saved_at: text("saved_at").parse::<Timestamp>().ok(),
        dns_relaxed: value["dns_relaxed"].as_bool().unwrap_or_default(),
    }
}

/// Recorded on a host where neither part runs.
#[test]
fn golden_restore() {
    for case in load::<Vec<Case<RestoreInput>>>("restore") {
        let input = &case.input;
        let dir = tempfile::tempdir().unwrap();
        let file = paths(dir.path()).state;
        if let Some(record) = &input.record {
            put(&file, record);
        }
        let bundles = agent(&Arc::new(Host::stopped()), dir.path());
        if input.reapply {
            let mut state = bundles.lock();
            state.relaxed = true;
            state.source = source_of(input.relaxed_source.as_ref().unwrap());
            bundles.reapply(&mut state);
        } else {
            bundles.restore_last_good(&[]);
        }
        let after = std::fs::read_to_string(&file).ok();
        case.check(&json!({
            "policy_source": bundles.policy_source(),
            "still_relaxed": bundles.lock().relaxed,
            "record_unchanged": after == input.record,
        }));
    }
}

#[derive(Deserialize)]
struct StateText {
    ebpf_state: String,
}

#[test]
fn golden_dns_relaxation() {
    for case in load::<Vec<Case<StateText>>>("dns_relaxation") {
        let sent = &case.input.ebpf_state;
        let relaxed = relax_for_dns(sent);
        let state: Value = serde_json::from_str(relaxed.as_deref().unwrap_or(sent)).unwrap();
        case.check(&json!({ "relaxed": relaxed.is_some(), "ebpf_state": state }));
    }
}

#[test]
fn a_restore_says_what_it_did() {
    let dir = tempfile::tempdir().unwrap();
    let file = paths(dir.path()).state;
    let host = Arc::new(Host::new());
    let restore = || agent(&host, dir.path()).restore_last_good(&[]);
    assert_eq!(restore(), RestoreOutcome::Nothing);
    put(&file, "{");
    assert!(
        matches!(restore(), RestoreOutcome::Failed(reason) if reason.contains("not a saved firewall record"))
    );
    put(&file, &record_of(r#"{"geo_mode":"deny"}"#));
    assert!(
        matches!(restore(), RestoreOutcome::Failed(reason) if reason.contains("GEO_MODE_INVALID"))
    );
    put(&file, &record_of("{}"));
    assert_eq!(restore(), RestoreOutcome::Restored);
}

#[test]
fn a_state_restored_without_a_pinned_control_plane_lets_dns_out_until_the_pin() {
    let dir = tempfile::tempdir().unwrap();
    let file = paths(dir.path()).state;
    put(&file, &record_of(DENY_EGRESS));
    let host = unpinned_host();
    let bundles = agent(&host, dir.path());
    // Refused as saved: nothing passes to resolve the control plane.
    assert_eq!(bundles.restore_last_good(&[]), RestoreOutcome::Relaxed);
    assert_eq!(allowed_ports(&host), [443, 53, 53]);
    assert!(bundles.policy_source().dns_relaxed);

    // A re-apply that fails is tried again at the next pin, also when that pin keeps the endpoints it had.
    let endpoints = [endpoint("203.0.113.9:9090")];
    host.fail(Call::Apply, TargetError::Failed("busy".into()));
    assert_eq!(bundles.pin_control_plane(&endpoints), endpoints);
    assert!(bundles.policy_source().dns_relaxed);
    assert_eq!(allowed_ports(&host), [443, 53, 53]);
    assert_eq!(bundles.pin_control_plane(&[]), endpoints);
    assert_eq!(allowed_ports(&host), [443]);
    let source = bundles.policy_source();
    assert!(!source.dns_relaxed);
    assert_eq!(
        (source.source, source.generation.as_str()),
        (PolicyOrigin::Saved, "5")
    );

    // The record holds the state as it was saved, and the endpoints once a handshake has proved them.
    assert_eq!(
        std::fs::read_to_string(&file).unwrap(),
        record_of(DENY_EGRESS)
    );
    assert_eq!(bundles.save_control_plane(&endpoints), endpoints);
    let record = std::fs::read_to_string(&file).unwrap();
    assert!(
        record.contains(r#""control_plane":["203.0.113.9:9090"]"#),
        "{record}"
    );
    assert!(!record.contains(r#""port":53"#), "{record}");
}

#[test]
fn a_push_replaces_a_relaxed_restore() {
    let dir = tempfile::tempdir().unwrap();
    put(&paths(dir.path()).state, &record_of(DENY_EGRESS));
    let host = unpinned_host();
    let bundles = agent(&host, dir.path());
    assert_eq!(bundles.restore_last_good(&[]), RestoreOutcome::Relaxed);
    bundles
        .apply(9, br#"{"ebpf_state":{"blocklist":[]}}"#)
        .unwrap();
    let applies = host.world().applied.len();
    bundles.pin_control_plane(&[endpoint("203.0.113.9:9090")]);
    assert_eq!(host.world().applied.len(), applies);
    assert_eq!(bundles.policy_source().source, PolicyOrigin::Live);
}

#[test]
fn pinned_endpoints_survive_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let endpoints = [endpoint("203.0.113.9:9090"), endpoint("[2001:db8::9]:9090")];
    let first = agent(&Arc::new(Host::new()), dir.path());
    assert_eq!(first.save_control_plane(&[]), []);
    first.save_control_plane(&endpoints);
    let body = format!(r#"{{"ebpf_state":{DENY_EGRESS}}}"#);
    first.apply(5, body.as_bytes()).unwrap();

    // The next start cannot resolve the name, which egress deny would block anyway.
    let host = unpinned_host();
    let second = agent(&host, dir.path());
    assert_eq!(second.restore_last_good(&[]), RestoreOutcome::Restored);
    assert_eq!(host.world().pins, [endpoints.to_vec()]);
    assert_eq!(allowed_ports(&host), [443]);
    assert_eq!(second.pin_control_plane(&[]), endpoints);
    assert_eq!(second.save_control_plane(&[]), endpoints);
}

/// One wrong DNS answer at boot must not cut the host off from its control plane.
#[test]
fn a_restore_keeps_the_saved_endpoints_until_others_prove_themselves() {
    let dir = tempfile::tempdir().unwrap();
    let file = paths(dir.path()).state;
    let saved = record_of("{}").replace(
        r#""ebpf_state""#,
        r#""control_plane":["203.0.113.10:443"],"ebpf_state""#,
    );
    put(&file, &saved);
    let old = endpoint("203.0.113.10:443");
    let answered = endpoint("198.51.100.66:443");
    let host = unpinned_host();
    let bundles = agent(&host, dir.path());
    bundles.restore_last_good(&[answered, old]);
    assert_eq!(host.world().pins, [vec![old, answered]]);
    assert_eq!(bundles.save_control_plane(&[]), [old]);
    assert_eq!(std::fs::read_to_string(&file).unwrap(), saved);

    bundles.pin_control_plane(&[answered]);
    assert_eq!(std::fs::read_to_string(&file).unwrap(), saved);
    // A bundle applied before the first handshake keeps what was proved.
    bundles
        .apply(9, br#"{"ebpf_state":{"blocklist":[]}}"#)
        .unwrap();
    let record = std::fs::read_to_string(&file).unwrap();
    assert!(
        record.contains(r#""control_plane":["203.0.113.10:443"]"#),
        "{record}"
    );

    bundles.save_control_plane(&[answered]);
    let record = std::fs::read_to_string(&file).unwrap();
    assert!(
        record.contains(r#""control_plane":["198.51.100.66:443"]"#),
        "{record}"
    );
}

#[test]
fn the_saved_and_the_resolved_endpoints_are_cut_to_what_the_map_holds() {
    let dir = tempfile::tempdir().unwrap();
    let saved = record_of("{}").replace(
        r#""ebpf_state""#,
        r#""control_plane":["203.0.113.10:443"],"ebpf_state""#,
    );
    put(&paths(dir.path()).state, &saved);
    let resolved: Vec<SocketAddr> = (1..=20)
        .map(|host| endpoint(&format!("198.51.100.{host}:443")))
        .collect();
    let host = unpinned_host();
    agent(&host, dir.path()).restore_last_good(&resolved);
    let pinned = host.world().pins[0].clone();
    assert_eq!(pinned.len(), 16);
    assert_eq!(pinned[0], endpoint("203.0.113.10:443"));
}

#[test]
fn asking_for_the_saved_endpoints_leaves_the_record() {
    let dir = tempfile::tempdir().unwrap();
    let file = paths(dir.path()).state;
    let saved = record_of("{}").replace(
        r#""ebpf_state""#,
        r#""control_plane":["203.0.113.10:443"],"ebpf_state""#,
    );
    put(&file, &saved);
    let bundles = agent(&Arc::new(Host::stopped()), dir.path());
    assert_eq!(bundles.save_control_plane(&[]), []);
    assert_eq!(std::fs::read_to_string(&file).unwrap(), saved);
}

#[test]
fn a_record_that_cannot_be_read_at_the_pin_is_read_again_at_the_next_one() {
    let dir = tempfile::tempdir().unwrap();
    let file = paths(dir.path()).state;
    put(&file, &record_of(DENY_EGRESS));
    let host = unpinned_host();
    let bundles = agent(&host, dir.path());
    assert_eq!(bundles.restore_last_good(&[]), RestoreOutcome::Relaxed);

    put(&file, "{");
    let endpoints = [endpoint("203.0.113.9:9090")];
    bundles.pin_control_plane(&endpoints);
    assert!(bundles.policy_source().dns_relaxed);

    put(&file, &record_of(DENY_EGRESS));
    bundles.pin_control_plane(&[]);
    assert!(!bundles.policy_source().dns_relaxed);
    assert_eq!(allowed_ports(&host), [443]);
}

#[test]
fn a_pin_that_fails_keeps_the_endpoints_and_a_missing_map_gives_none() {
    let dir = tempfile::tempdir().unwrap();
    let host = Arc::new(Host::new());
    let bundles = agent(&host, dir.path());
    let old = [endpoint("203.0.113.9:9090")];
    let new = [endpoint("203.0.113.10:9090")];
    assert_eq!(bundles.pin_control_plane(&[]), []);
    assert_eq!(bundles.pin_control_plane(&old), old);
    host.fail(Call::Pin, TargetError::Failed("map full".into()));
    assert_eq!(bundles.pin_control_plane(&new), old);
    host.world().control_plane_map = false;
    assert_eq!(bundles.pin_control_plane(&new), []);
    host.world().firewall = false;
    assert_eq!(bundles.pin_control_plane(&new), []);
}

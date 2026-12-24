use std::{net::IpAddr, sync::Arc};

use rustix::time::{ClockId, clock_gettime};
use serde_json::{Value, json};
use wafio_host_bpf::{
    FirewallMaps,
    abi::{BandwidthState, Be16, ConnKey, ConnVal, IpKey},
    fake::{FakeMap, firewall_maps},
};
use wafio_host_bundle::{
    Bundles, FirewallTarget, LastGood, LastGoodPaths, PolicyTarget, TargetError, TraceConfigTarget,
};
use wafio_host_control::{BundleSink, FastBatch, HostInfo, HostReport, SlowBatch, TelemetrySource};
use wafio_host_model::{
    firewall::{DesiredState, GuardCode},
    trace::{EnforcementPolicy, TraceConfig},
};

use super::*;

fn state(json: Value) -> DesiredState {
    serde_json::from_value(json).unwrap()
}

fn policy(id: u32) -> EnforcementPolicy {
    let policy = json!({"id": id, "name": "p", "action": "alert", "match_comm": "nc"});
    serde_json::from_value(policy).unwrap()
}

fn reports(parts: Parts) -> Reports {
    Reports {
        parts,
        host: HostInfo::default(),
        data: DataFiles {
            dir: "/nonexistent".into(),
            configured: Default::default(),
        },
    }
}

fn slow(parts: Parts, snapshots: bool) -> SlowBatch {
    let mut batch = SlowBatch::default();
    reports(parts).fill_slow(&mut batch, snapshots);
    batch
}

fn rows(list: &Option<Box<serde_json::value::RawValue>>) -> usize {
    let list: Vec<Value> = serde_json::from_str(list.as_ref().unwrap().get()).unwrap();
    list.len()
}

/// Both tables hold 501 rows.
fn busy_firewall() -> FirewallMaps {
    let mut maps = firewall_maps();
    let up = clock_gettime(ClockId::Monotonic);
    let now = up.tv_sec as u64 * 1_000_000_000;
    for n in 0..=500_u16 {
        let [high, low] = n.to_be_bytes();
        let src = IpKey::from(IpAddr::from([10, 0, high, low]));
        let flow = ConnKey {
            src,
            dst: IpKey::from(IpAddr::from([198, 51, 100, 1])),
            src_port: Be16::from(40_000),
            dst_port: Be16::from(443),
            proto: 6,
            ..ConnKey::default()
        };
        let seen = ConnVal {
            last_seen_ns: now,
            tcp_state: 1,
            ..ConnVal::default()
        };
        maps.conntrack.insert(&flow, &seen).unwrap();
        let traffic = BandwidthState::default();
        maps.bandwidth.insert(&src, &traffic).unwrap();
    }
    maps
}

#[test]
fn a_part_that_does_not_run_says_so() {
    let parts = Parts::default();
    let missing = |part| TargetError::NotRunning(part);
    let (firewall, tracing) = (missing("the kernel firewall"), missing("runtime tracing"));
    assert_eq!(parts.snapshot().unwrap_err(), firewall);
    assert_eq!(
        parts.apply_state(&DesiredState::default()).unwrap_err(),
        firewall
    );
    let endpoints = ["192.0.2.1:9090".parse().unwrap()];
    assert_eq!(
        FirewallTarget::pin_control_plane(&parts, &endpoints).unwrap_err(),
        firewall
    );
    assert_eq!(
        parts.set_config(TraceConfig::default()).unwrap_err(),
        tracing
    );
    assert_eq!(parts.replace(Vec::new()).unwrap_err(), tracing);
    assert!(!parts.running() && parts.policies().is_empty());
}

#[test]
fn a_firewall_refusal_keeps_its_code_and_a_failed_write_is_no_refusal() {
    let mut maps = firewall_maps();
    let blocked = FakeMap::new(100);
    maps.block4 = Some(blocked.boxed());
    let parts = Parts {
        firewall: Some(fakes::firewall_over(maps)),
        ..Parts::default()
    };
    let deny = json!({"port_policy_config": {"enabled": true, "default_ingress": "deny", "default_egress": "allow"}});
    let refused = parts.apply_state(&state(deny)).unwrap_err();
    assert!(
        matches!(
            refused,
            TargetError::Refused {
                code: Some(GuardCode::ConntrackRequired),
                ..
            }
        ),
        "{refused:?}"
    );

    blocked.fail_after(0);
    let block = state(json!({"blocklist": [{"ip": "192.0.2.1"}]}));
    let failed = parts.apply_state(&block).unwrap_err();
    assert!(matches!(failed, TargetError::Failed(_)), "{failed:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_bad_trace_config_and_bad_policies_are_refused() {
    let (tracing, _refresh) = fakes::tracing();
    let parts = Parts {
        tracing: Some(tracing),
        ..Parts::default()
    };
    assert!(parts.running());
    let twice = parts.replace(vec![policy(1), policy(1)]).unwrap_err();
    assert!(
        matches!(twice, TargetError::Refused { code: None, .. }),
        "{twice:?}"
    );
    parts.replace(vec![policy(1)]).unwrap();
    assert_eq!(parts.policies().len(), 1);

    let unknown = json!({"enabled": true, "event_types": ["no such event"]});
    let unknown: TraceConfig = serde_json::from_value(unknown).unwrap();
    let refused = parts.set_config(unknown).unwrap_err();
    assert!(
        matches!(refused, TargetError::Refused { code: None, .. }),
        "{refused:?}"
    );
}

#[test]
fn snapshots_are_capped_and_sent_only_when_asked_for() {
    let parts = Parts {
        firewall: Some(fakes::firewall_over(busy_firewall())),
        ..Parts::default()
    };
    let watched = slow(parts.clone(), true);
    assert_eq!(
        (rows(&watched.connections), rows(&watched.bandwidth)),
        (500, 500)
    );
    let unwatched = slow(parts, false);
    assert!(unwatched.connections.is_none() && unwatched.bandwidth.is_none());
    assert!(unwatched.host_info.is_some() && unwatched.firewall_status.is_some());
    assert!(unwatched.trace_status.is_none() && unwatched.trace_stats.is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn policy_hits_go_in_the_order_of_their_ids() {
    let (tracing, _refresh) = fakes::tracing();
    let policies = [9, 2, 5].map(policy).to_vec();
    tracing.enforcer.replace_policies(policies).unwrap();
    let batch = slow(
        Parts {
            tracing: Some(tracing),
            ..Parts::default()
        },
        false,
    );
    let hits: Value = serde_json::from_str(batch.rule_stats["trace_policies"].get()).unwrap();
    assert_eq!(
        hits,
        json!([
            {"policy_id": 2, "hit_count": 0},
            {"policy_id": 5, "hit_count": 0},
            {"policy_id": 9, "hit_count": 0},
        ])
    );
    assert!(batch.trace_status.is_some() && batch.trace_stats.is_some());
    assert!(batch.firewall_status.is_none());
}

#[test]
fn a_firewall_that_did_not_start_is_reported_with_its_reason() {
    let reason = "the kernel firewall did not start: no BTF";
    let failed = slow(
        Parts {
            firewall_failure: Some(reason.into()),
            ..Parts::default()
        },
        true,
    );
    let status: Value = serde_json::from_str(failed.firewall_status.unwrap().get()).unwrap();
    assert_eq!(status["running"], false);
    assert_eq!(status["coverage_warnings"], json!([reason]));
    assert!(failed.connections.is_none() && failed.rule_stats.is_empty());

    assert!(slow(Parts::default(), true).firewall_status.is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_fast_batch_holds_what_the_parts_have() {
    let (tracing, _refresh) = fakes::tracing();
    let firewall = fakes::firewall();
    let parts = Parts {
        firewall: Some(firewall.clone()),
        tracing: Some(tracing),
        ..Parts::default()
    };
    let reports = reports(parts);
    // Before the job has read the counters there are none to send.
    let mut early = FastBatch::default();
    reports.fill_fast(&mut early, 500, true);
    assert!(early.metrics.is_none());
    firewall.poll_counters();

    let mut batch = FastBatch::default();
    reports.fill_fast(&mut batch, 500, true);
    assert!(batch.metrics.is_some() && batch.forward.is_some());
    assert!(!reports.urgent() && !reports.full_batch_waiting());

    let mut last = FastBatch::default();
    reports.fill_fast(&mut last, 500, false);
    assert!(last.metrics.is_none());
}

#[test]
fn the_host_names_what_its_firewall_can_do() {
    let host = |parts| -> Value { serde_json::from_slice(&reports(parts).host_info()).unwrap() };
    let running = host(Parts {
        firewall: Some(fakes::firewall()),
        ..Parts::default()
    });
    let features = ["allowlist_ports", "other_protocols", "control_plane_egress"];
    assert_eq!(running["firewall_features"], json!(features));
    assert_eq!(host(Parts::default()).get("firewall_features"), None);
}

fn commands(parts: &Parts, state: &std::path::Path) -> Commands {
    let targets = Arc::new(parts.clone());
    let last_good = LastGood::new(LastGoodPaths {
        state: state.into(),
        fallback: None,
        shared: None,
    });
    Commands {
        bundles: Bundles::new(targets.clone(), targets.clone(), targets, last_good),
        tracing: parts.tracing.as_ref().map(|part| part.runtime.clone()),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unreadable_chain_message_leaves_no_kill_chain_in_force() {
    let (tracing, _refresh) = fakes::tracing();
    let runtime = tracing.runtime.clone();
    let parts = Parts {
        tracing: Some(tracing),
        ..Parts::default()
    };
    let commands = commands(&parts, "/nonexistent/state.json".as_ref());
    let chain = json!({
        "id": "open-exec", "name": "Open_Exec", "entity": "process", "max_span": 300_000_000_000_i64,
        "action": "kill", "stages": [
            {"conditions": [{"field": "event_name", "op": "eq", "value": "openat"}]},
            {"within": 60_000_000_000_i64, "conditions": [{"field": "event_name", "op": "eq", "value": "execve"}]},
        ],
    });
    let one_of_two = json!({"rules": [chain, null]}).to_string();
    commands.kill_chains(one_of_two.as_bytes());
    assert_eq!(runtime.status().correlation_rules, 1);
    commands.kill_chains(b"{");
    assert_eq!(runtime.status().correlation_rules, 0);
}

#[test]
fn a_bundle_reaches_the_firewall_and_its_source_is_reported() {
    let dir = tempfile::tempdir().unwrap();
    let firewall = fakes::firewall();
    let parts = Parts {
        firewall: Some(firewall.clone()),
        ..Parts::default()
    };
    let commands = commands(&parts, &dir.path().join("state.json"));
    let source = || -> Value { serde_json::from_slice(&commands.policy_source()).unwrap() };
    assert_eq!(source(), json!({"source": "default"}));
    let bundle = br#"{"ebpf_state":{"blocklist":[{"ip":"192.0.2.1"}]}}"#;
    commands.apply("command", 7, bundle).unwrap();
    assert_eq!(firewall.blocklist(0).unwrap()[0].ip, "192.0.2.1");
    assert_eq!(source(), json!({"source": "live", "generation": "7"}));
    let endpoints = ["192.0.2.9:9090".parse().unwrap()];
    assert_eq!(commands.save_control_plane(&endpoints), endpoints);
    assert_eq!(commands.save_control_plane(&[]), endpoints);

    // Without a tracer the messages for it are dropped.
    commands.kill_chains(b"{");
}

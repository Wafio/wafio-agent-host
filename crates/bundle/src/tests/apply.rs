use std::{sync::Arc, time::SystemTime};

use serde::Deserialize;
use serde_json::{Value, json};
use wafio_host_golden::{Case, assert_matches, load};
use wafio_host_model::{
    Refusal, Timestamp,
    firewall::{FeatureSet, HostFacts},
    trace::EnforcementPolicy,
};

use super::{
    agent,
    fake::{Call, Host},
    paths,
};
use crate::{PolicyOrigin, TargetError, generations::Generations, sections};

const BEFORE: &str = r#"[{"id":1,"name":"before","enabled":true,"event_types":["execve"],"match_comm":"nc","action":"alert"}]"#;

fn before() -> Vec<EnforcementPolicy> {
    let mut policies: Vec<EnforcementPolicy> = serde_json::from_str(BEFORE).unwrap();
    policies[0].match_comm_mode = "substring".into();
    policies[0].resolve_enforcement_mode();
    policies
}

#[derive(Deserialize)]
struct BundleInput {
    bundle_json: String,
    generation: i64,
    tracing: bool,
}

/// The files were recorded on a host with a tracer whose maps are not loaded and no firewall.
#[test]
fn golden_host_bundle() {
    for case in load::<Vec<Case<BundleInput>>>("host_bundle") {
        let input = &case.input;
        let dir = tempfile::tempdir().unwrap();
        let host = Arc::new(Host::new());
        {
            let mut world = host.world();
            world.firewall = false;
            world.tracing = input.tracing;
            if input.tracing {
                world.policies = before();
            }
        }
        let no_maps = TargetError::Failed("trace config map not available".into());
        host.fail(Call::SetConfig, no_maps);
        let bundles = agent(&host, dir.path());
        let result = bundles.apply(input.generation, input.bundle_json.as_bytes());
        case.check(&json!({
            "error": result.err().map_or_else(String::new, |refusal| refusal.to_string()),
            "policies": input.tracing.then(|| host.world().policies.clone()),
            "last_good_saved": paths(dir.path()).state.exists(),
            "policy_source": bundles.policy_source(),
        }));
    }
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Env {
    ssh_ports: Vec<u16>,
    control_plane_port: u16,
    exemptions: bool,
    control_plane_unpinned: bool,
    geo_allow_supported: bool,
    allowlist_ports_supported: bool,
}

#[derive(Deserialize)]
struct StateInput {
    env: Env,
    state: Value,
}

/// Folding the port-scoped entries into the allowlist is the firewall's, which has its own golden file for it. Here
/// both keys must reach it as sent, and the refusal, the warnings and the config must come out as recorded.
#[test]
fn golden_state_checks() {
    for case in load::<Vec<Case<StateInput>>>("state_checks") {
        let env = &case.input.env;
        let dir = tempfile::tempdir().unwrap();
        let host = Arc::new(Host::new());
        host.world().facts = HostFacts {
            ssh_ports: env.ssh_ports.clone(),
            ssh_ports_known: !env.ssh_ports.is_empty(),
            features: FeatureSet {
                lockout_exemptions: env.exemptions,
                geo_allow: env.geo_allow_supported,
                allowlist_ports: env.allowlist_ports_supported,
                egress_ipv6: true,
                ..FeatureSet::default()
            },
            control_plane_port: env.control_plane_port,
            control_plane_unpinned: env.control_plane_unpinned,
            now: Timestamp::from(SystemTime::now()),
        };
        let body = json!({ "ebpf_state": case.input.state }).to_string();
        let result = agent(&host, dir.path()).apply(1, body.as_bytes());
        let (code, reason, warnings) = match result {
            Ok(report) => ("", String::new(), report.warnings),
            Err(Refusal::State { code, reason }) => {
                (code.map_or("", |code| code.as_str()), reason, Vec::new())
            }
            Err(other) => panic!("{}: {other}", case.name),
        };
        let handed = host.world().applied.pop().unwrap();
        let mut actual = json!({
            "refused_code": code,
            "refused": reason,
            "allowlist_scoped_skipped": 0,
            "allowlist": handed.allowlist,
            "warnings": warnings,
        });
        if let Some(config) = &handed.config {
            actual["config"] = json!(config);
        }
        let mut expected = case.expected().clone();
        if let Some(scoped) = &handed.allowlist_scoped {
            assert_eq!(scoped.len(), 2, "{}", case.name);
            assert_eq!(handed.allowlist.map_or(0, |list| list.len()), 2);
            // The firewall folds the scoped entries into the allowlist, and its own golden cases cover that.
            for columns in [&mut actual, &mut expected] {
                let columns = columns.as_object_mut().unwrap();
                columns.remove("allowlist");
                columns.remove("allowlist_scoped_skipped");
            }
        }
        assert_matches(&case.name, &expected, &actual);
    }
}

#[derive(Deserialize)]
struct Delivery {
    generation: i64,
    bundle_json: String,
    apply_error: Option<String>,
}

#[test]
fn golden_generations() {
    for case in load::<Vec<Case<Vec<Delivery>>>>("generations") {
        let mut generations = Generations::default();
        let results: Vec<Value> = case
            .input
            .iter()
            .map(|delivery| {
                let mut applied = false;
                let error = (|| {
                    let sections = sections::split(delivery.bundle_json.as_bytes())?;
                    if !generations.admit(delivery.generation, &sections)? {
                        return Ok(());
                    }
                    applied = true;
                    if let Some(error) = &delivery.apply_error {
                        return Err(Refusal::Bundle(error.clone()));
                    }
                    generations.record(delivery.generation, &sections);
                    Ok(())
                })();
                let error = error
                    .err()
                    .map_or_else(String::new, |error| error.to_string());
                json!({ "error": error, "applied": applied })
            })
            .collect();
        case.check(&results);
    }
}

#[test]
fn a_bundle_that_cannot_be_applied_is_refused_with_a_reason() {
    let dir = tempfile::tempdir().unwrap();
    let bundles = agent(&Arc::new(Host::stopped()), dir.path());
    for (body, want) in [
        ("not json", "expected"),
        ("null", "empty host bundle"),
        (
            r#"{"bogus":{}}"#,
            r#"unsupported host bundle section "bogus""#,
        ),
        (r#"{"trace_policies":null,"bogus":1}"#, r#"section "bogus""#),
        (r#"{"trace_policies":[]}"#, "runtime tracing unavailable"),
        (
            r#"{"trace_policies":[[2,"positional"]]}"#,
            "not a JSON object",
        ),
        (r#"{"trace_policies":[null]}"#, "not a JSON object"),
        (r#"{"ebpf_state":null}"#, "ebpf_state must be an object"),
        (r#"{"ebpf_state":[]}"#, "apply refused (STATE_INVALID)"),
        (r#"{"ebpf_state":{"config":{}}}"#, "firewall unavailable"),
        (
            r#"{"ebpf_state":{"blocklist":[{"ip":"10.1.1.1"}]}}"#,
            "firewall unavailable",
        ),
        (
            r#"{"ebpf_state":{"blocklist":[{"ip":"10.0.0.0/33"}]}}"#,
            "the previous firewall policy stays in force",
        ),
        // A policy the host cannot enforce must not be acknowledged, with or without country lists to write.
        (
            r#"{"ebpf_state":{"geo_mode":"allow","geo_allowed":["ID"],"geo_allow_acknowledged":true,
                "config":null}}"#,
            "apply refused (CONNTRACK_REQUIRED)",
        ),
        (
            r#"{"ebpf_state":{"geo_allowed":["ID"]}}"#,
            "firewall unavailable",
        ),
    ] {
        let error = bundles.apply(1, body.as_bytes()).unwrap_err().to_string();
        assert!(error.contains(want), "{body}: {error}");
    }
    assert!(bundles.apply(1, br#"{"ebpf_state":{}}"#).is_ok());
}

#[test]
fn a_trace_config_the_tracer_would_refuse_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let host = Arc::new(Host::new());
    let body = br#"{"ebpf_state":{"blocklist":[],"trace_config":{"event_types":["nope"]}}}"#;
    let error = agent(&host, dir.path()).apply(1, body).unwrap_err();
    assert!(
        error
            .to_string()
            .starts_with("apply refused (STATE_INVALID)")
    );
    assert_eq!(host.world().calls, []);
}

#[test]
fn a_refused_bundle_keeps_the_last_good_record() {
    let dir = tempfile::tempdir().unwrap();
    let host = Arc::new(Host::new());
    let bundles = agent(&host, dir.path());
    bundles.apply(5, br#"{"ebpf_state":{}}"#).unwrap();
    let saved = std::fs::read(paths(dir.path()).state).unwrap();
    for (state, code) in [
        (
            r#"{"port_policies":[{"port":22,"proto":"tcp","direction":"ingress","action":"Allow"}]}"#,
            "PORT_POLICY_INVALID",
        ),
        (
            r#"{"config":{"global":{"enable_conntrack":true}},
                "port_policy_config":{"enabled":true,"default_ingress":"deny","default_egress":"allow"},
                "port_policies":[{"port":80,"proto":"udp","direction":"ingress","action":"allow"}]}"#,
            "SSH_ALLOW_REQUIRED",
        ),
        (r#"{"port_policies":"nope"}"#, "STATE_INVALID"),
    ] {
        let body = format!(r#"{{"ebpf_state":{state}}}"#);
        let error = bundles.apply(6, body.as_bytes()).unwrap_err().to_string();
        assert!(
            error.starts_with(&format!("apply refused ({code})")),
            "{error}"
        );
    }
    assert_eq!(std::fs::read(paths(dir.path()).state).unwrap(), saved);
    let source = bundles.policy_source();
    assert_eq!(source.source, PolicyOrigin::Live);
    assert_eq!(source.generation, "5");
}

#[test]
fn a_delivery_applies_once_and_again_after_a_failure_or_a_change() {
    let dir = tempfile::tempdir().unwrap();
    let host = Arc::new(Host::new());
    let bundles = agent(&host, dir.path());
    let replaced = || {
        let calls = &host.world().calls;
        calls.iter().filter(|&&call| call == Call::Replace).count()
    };
    let empty = br#"{"trace_policies":[]}"#;
    let changed = br#"{"trace_policies":[{"id":1,"name":"a","action":"alert","match_comm":"sh"}]}"#;
    host.fail(Call::Replace, TargetError::Failed("map full".into()));
    assert!(bundles.apply(2, empty).is_err());
    let after_failure = replaced();
    bundles.apply(2, empty).unwrap();
    bundles.apply(2, empty).unwrap();
    assert_eq!(replaced(), after_failure + 1);
    assert!(bundles.apply(1, empty).is_err());
    bundles.apply(2, changed).unwrap();
    bundles.apply(2, changed).unwrap();
    assert_eq!(replaced(), after_failure + 2);
    // The state section has generations of its own.
    bundles.apply(1, br#"{"ebpf_state":{}}"#).unwrap();
}

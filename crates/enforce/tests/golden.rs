//! Replays the recorded decisions.

mod support;

use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use support::{Setup, event, host};
use wafio_host_enforce::ReplaceError;
use wafio_host_golden::{Case, assert_matches, load};
use wafio_host_model::trace::{
    Action, Category, EnforcementPolicy, QueueClass, Severity, TraceEvent,
};

#[derive(Deserialize)]
struct LoadInput {
    policies: Option<Vec<EnforcementPolicy>>,
    kernel: bool,
}

#[derive(Serialize)]
struct Installed<'a> {
    id: u32,
    action: &'a str,
    match_comm_mode: &'a str,
    kernel_enforce: bool,
    kernel_enforce_requested: bool,
    auto_downgraded: bool,
    enforcement_mode: &'a str,
}

fn installed(policy: &EnforcementPolicy) -> Installed<'_> {
    Installed {
        id: policy.id,
        action: &policy.action,
        match_comm_mode: &policy.match_comm_mode,
        kernel_enforce: policy.kernel_enforce,
        kernel_enforce_requested: policy.kernel_enforce_requested,
        auto_downgraded: policy.auto_downgraded,
        enforcement_mode: &policy.enforcement_mode,
    }
}

#[tokio::test]
async fn a_policy_list_loads_as_recorded() {
    for case in load::<Vec<Case<LoadInput>>>("policy_load") {
        let setup = Setup {
            rules_capacity: if case.input.kernel { 64 } else { 0 },
            ..Setup::default()
        };
        let host = setup.start().await;
        let policies = case.input.policies.clone().unwrap_or_default();
        let actual = match host.enforcer.replace_policies(policies) {
            Ok(_) => {
                let policies = host.enforcer.policies();
                let rules: Vec<Value> = (host.rules.entries().iter())
                    .map(|(kind, rule)| {
                        json!({"event_type": kind, "action": rule.action,
                            "min_severity": rule.min_severity, "policy_id": rule.policy_id})
                    })
                    .collect();
                let policies: Vec<_> = policies.iter().map(installed).collect();
                json!({"policies": policies, "kernel_rules": rules})
            }
            Err(ReplaceError::Invalid { source, .. }) => json!({"error": source.0}),
            Err(ReplaceError::Duplicate(id)) => {
                json!({"error": format!("duplicate policy ID {id}")})
            }
            Err(error) => panic!("{}: {error}", case.name),
        };
        case.check(&actual);
    }
}

#[derive(Deserialize)]
struct MatchInput {
    policies: Option<Vec<EnforcementPolicy>>,
    event: MatchEvent,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct MatchEvent {
    event_name: String,
    severity: u32,
    comm: String,
    filename: String,
    uid: u32,
    port: u16,
    addr: String,
    action: u32,
    policy_id: u32,
}

fn traced(input: &MatchEvent) -> TraceEvent {
    let mut traced = event("openat");
    // A name that is no kind of event stays as written.
    traced.name = Box::leak(input.event_name.clone().into_boxed_str());
    traced.severity = Severity::from_number(input.severity).unwrap();
    traced.comm = input.comm.as_str().into();
    traced.filename = input.filename.as_str().into();
    traced.uid = input.uid;
    traced.port = input.port;
    traced.address = input.addr.parse::<IpAddr>().ok();
    traced.action = Action::from_number(input.action).unwrap();
    traced.policy_id = input.policy_id;
    traced
}

#[tokio::test]
async fn an_event_is_acted_on_as_recorded() {
    let cases = load::<Vec<Case<MatchInput>>>("policy_match");
    for case in cases {
        let host = host().await;
        host.replace(case.input.policies.clone().unwrap_or_default());
        let mut event = traced(&case.input.event);
        let before = event.action;
        host.enforcer.on_event(&mut event);
        let effect = if !host.signals.killed().is_empty() {
            "kill"
        } else if before != event.action && event.action == Action::Simulate {
            "simulate"
        } else {
            ""
        };
        let expected = case.expected();
        assert_matches(
            &case.name,
            &expected["on_event"],
            &json!({"action": event.action.number(), "action_name": event.action.name(),
                "policy_id": event.policy_id}),
        );
        assert_matches(&case.name, &expected["effect"], &effect);
    }
}

#[derive(Deserialize)]
struct QueueInput {
    policies: Option<Vec<EnforcementPolicy>>,
    event: QueueEvent,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct QueueEvent {
    event_type: u32,
    category: String,
    severity: u32,
    filename: String,
    flags: u32,
    action: u32,
    outcome_update: bool,
}

/// Only the class: whether an event is sent at once is a rule of the send queue.
#[tokio::test]
async fn the_kept_names_class_an_event_as_recorded() {
    for case in load::<Vec<Case<QueueInput>>>("queue_class") {
        let host = host().await;
        host.replace(case.input.policies.clone().unwrap_or_default());
        let input = &case.input.event;
        let category = (input.category.split(','))
            .filter_map(Category::from_name)
            .fold(Category::default(), Category::union);
        let event = TraceEvent {
            kind: input.event_type,
            category,
            severity: Severity::from_number(input.severity).unwrap(),
            filename: input.filename.as_str().into(),
            flags: input.flags,
            action: Action::from_number(input.action).unwrap(),
            outcome_update: input.outcome_update,
            ..TraceEvent::default()
        };
        let class = match host.enforcer.keep_names().class_of(&event) {
            QueueClass::Significant => "significant",
            QueueClass::Watched => "watched",
            QueueClass::Noise => "noise",
        };
        assert_matches(&case.name, &case.expected()["class"], &class);
    }
}

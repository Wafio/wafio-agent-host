use serde_json::{Value, json};
use wafio_host_golden::{assert_matches, load};

use super::*;
use crate::{dest_scope::dest_scope, test_events::open};

fn golden_message(case: &Value) -> Vec<u8> {
    let mut message = case["message"]
        .as_str()
        .expect("message")
        .as_bytes()
        .to_vec();
    if let Some(size) = case["pad_to_bytes_with_spaces"].as_u64() {
        message.resize(size as usize, b' ');
    }
    message
}

#[test]
fn reads_the_golden_messages() {
    for case in load::<Vec<Value>>("correlation_messages") {
        let name = case["name"].as_str().expect("name");
        let expected = &case["expected"];
        let parsed = parse_kill_chains(&golden_message(&case));
        if let Some(error) = expected["error"].as_str() {
            let refused = parsed.expect_err(name).to_string();
            assert!(error.starts_with(&refused), "{name}: {error}");
            continue;
        }
        let parsed = parsed.expect(name);
        assert_eq!(parsed.dropped as u64, expected["dropped"], "{name}");
        let rules = expected["rules"].as_array().map_or(&[][..], Vec::as_slice);
        assert_eq!(parsed.chains.len(), rules.len(), "{name}");
        for (chain, rule) in parsed.chains.iter().zip(rules) {
            let stages = rule["stages"].as_array().expect("stages");
            assert_eq!(chain.stages.len(), stages.len(), "{name}");
            for (stage, expected) in chain.stages.iter().zip(stages) {
                let specs: Vec<ConditionSpec> =
                    serde_json::from_value(expected["conditions"].clone()).expect("conditions");
                assert_eq!(
                    stage.when,
                    StageConditions::compile(specs.iter().map(Some)),
                    "{name}"
                );
                assert_eq!(
                    stage.within.as_nanos() as u64,
                    expected["within_ns"],
                    "{name}"
                );
            }
            let actual = json!({
                "id": chain.id(),
                "name": chain.name,
                "label": chain.label(),
                "entity": match chain.scope() {
                    Scope::Process => "process",
                    Scope::Cgroup => "cgroup",
                },
                "max_span_ns": chain.max_span().as_nanos() as u64,
            });
            let mut rule = rule.clone();
            rule.as_object_mut().expect("a rule").remove("stages");
            assert_matches(name, &rule, &actual);
        }
    }
}

/// A two stage chain whose second stage is `last`.
pub(crate) fn chain(entity: &str, last: Value) -> KillChain {
    let message = json!({"rules": [{
        "id": "c", "name": "Chain", "entity": entity, "action": "kill", "max_span": 300_000_000_000_u64,
        "stages": [
            {"conditions": [{"field": "event_name", "op": "eq", "value": "openat"}]},
            {"within": 60_000_000_000_u64, "conditions": last},
        ],
    }]});
    let mut parsed = parse_kill_chains(message.to_string().as_bytes()).expect("a message");
    parsed.chains.pop().expect("a chain")
}

fn condition(field: &str, op: &str, value: Value) -> Value {
    json!({"field": field, "op": op, "value": value})
}

#[test]
fn destination_scopes() {
    for (address, scope) in [
        ("", "none"),
        ("127.0.0.53", "loopback"),
        ("::1", "loopback"),
        ("10.1.2.3", "private"),
        ("172.16.0.1", "private"),
        ("192.168.0.1", "private"),
        ("100.64.0.1", "private"),
        ("100.128.0.1", "public"),
        ("169.254.169.254", "private"),
        ("fe80::1", "private"),
        ("fd12::1", "private"),
        ("0.0.0.0", "local"),
        ("224.0.0.251", "local"),
        ("255.255.255.255", "local"),
        ("8.8.8.8", "public"),
        ("2606:4700::1111", "public"),
        ("::ffff:10.0.0.1", "private"),
    ] {
        assert_eq!(dest_scope(address.parse().ok()), scope, "{address}");
    }
}

#[test]
fn a_severity_condition_is_a_threshold() {
    for severity in 0..=4 {
        let event = TraceEvent {
            severity: wafio_host_model::trace::Severity::from_number(severity).expect("a severity"),
            ..open("app", "/x")
        };
        let at_least = chain("process", json!([condition("severity", "eq", json!(3))]));
        let below = chain("process", json!([condition("severity", "neq", json!(3))]));
        let view = ChainEvent::unclassified(&event);
        assert_eq!(at_least.stages[1].when.hold(&view), severity >= 3);
        assert_eq!(below.stages[1].when.hold(&view), severity < 3);
    }
}

#[test]
fn an_operand_that_is_not_a_string_reads_as_the_empty_string() {
    let chain = chain("process", json!([condition("comm", "neq", json!(5))]));
    let event = open("app", "/x");
    assert!(chain.stages[1].when.hold(&ChainEvent::unclassified(&event)));
}

#[test]
fn an_event_concerns_a_chain_when_it_meets_a_stage() {
    let chain = chain("process", json!([condition("comm", "eq", json!("sh"))]));
    assert!(chain.concerns(&open("app", "/x")));
    let other = TraceEvent {
        name: "connect",
        comm: "sh".into(),
        ..TraceEvent::default()
    };
    assert!(chain.concerns(&other));
    let neither = TraceEvent {
        name: "connect",
        ..TraceEvent::default()
    };
    assert!(!chain.concerns(&neither));
}

#[test]
fn only_a_step_the_kernel_can_judge_is_armed() {
    let event_name = |name: &str| condition("event_name", "eq", json!(name));
    let public = condition("dest_scope", "eq", json!("public"));
    for (entity, last, armed) in [
        (
            "process",
            json!([
                event_name("execve"),
                condition("parent_comm", "in", json!(["nginx"]))
            ]),
            true,
        ),
        (
            "process",
            json!([
                condition("event_name", "in", json!(["connect", "sendto"])),
                public
            ]),
            true,
        ),
        (
            "process",
            json!([
                event_name("connect"),
                condition("dest_scope", "in", json!(["public"]))
            ]),
            true,
        ),
        ("cgroup", json!([event_name("connect")]), true),
        (
            "cgroup",
            json!([event_name("execve"), condition("comm", "eq", json!("sh"))]),
            false,
        ),
        (
            "process",
            json!([
                event_name("openat"),
                condition("filename", "starts_with", json!("/etc/"))
            ]),
            false,
        ),
        (
            "process",
            json!([
                event_name("connect"),
                condition("dest_scope", "eq", json!("private"))
            ]),
            false,
        ),
        (
            "process",
            json!([
                event_name("connect"),
                condition("dest_scope", "in", json!(["public", "none"]))
            ]),
            false,
        ),
        ("process", json!([event_name("execve"), public]), false),
        (
            "process",
            json!([condition("comm", "eq", json!("sh"))]),
            false,
        ),
        (
            "process",
            json!([condition("event_name", "neq", json!("execve"))]),
            false,
        ),
        ("process", json!([event_name("clone")]), false),
        (
            "process",
            json!([event_name("execve"), event_name("openat")]),
            false,
        ),
    ] {
        assert_eq!(
            chain(entity, last.clone()).can_arm(),
            armed,
            "{entity} {last}"
        );
    }
}

#[test]
fn only_the_names_every_condition_allows_are_armed() {
    let named = |op, value| condition("event_name", op, value);
    let chain = chain(
        "process",
        json!([
            named("in", json!(["openat", "execve", "chmod"])),
            named("in", json!(["execve", "openat"])),
            named("eq", json!("execve")),
        ]),
    );
    let plan = chain.arm_plan().expect("a plan");
    assert_eq!(plan.event_names, ["execve"]);
}

#[test]
fn a_message_that_is_not_an_object_is_refused() {
    for message in [&b"[]"[..], b"[[]]", b"null", b"\"rules\""] {
        assert_eq!(parse_kill_chains(message).err(), Some(ChainError::Invalid));
    }
    let listed = parse_kill_chains(br#"{"rules":[["id"],null]}"#).expect("a list");
    assert_eq!((listed.chains.len(), listed.dropped), (0, 2));
}

//! No input makes the crate panic, and the same input gets the same answer.

use std::net::IpAddr;

use proptest::prelude::*;
use serde_json::{Value, json};
use wafio_host_model::{
    Timestamp,
    trace::{Action, Category, ContainerInfo, Severity, TraceEvent},
};
use wafio_host_trace_rules::{ChainTracker, ForwardFilter, classify, parse_kill_chains};

const FIELDS: [&str; 21] = [
    "comm",
    "parent_comm",
    "grandparent_comm",
    "event_name",
    "category",
    "filename",
    "args",
    "addr",
    "container_image",
    "container_name",
    "severity",
    "port",
    "uid",
    "gid",
    "addr_family",
    "flags",
    "detail",
    "ret_val",
    "is_container",
    "exe_verified",
    "dest_scope",
];
const OPERATORS: [&str; 12] = [
    "eq",
    "neq",
    "in",
    "not_in",
    "starts_with",
    "starts_with_any",
    "contains",
    "glob",
    "gte",
    "lte",
    "bit_and",
    "bit_none",
];
const WORDS: [&str; 16] = [
    "openat",
    "execve",
    "connect",
    "rename",
    "sh",
    "php",
    "nginx",
    "file",
    "network",
    "/tmp/",
    "/etc/shadow",
    "public",
    "8.8.8.8",
    "*[a-",
    "\\",
    "",
];

fn word() -> impl Strategy<Value = String> {
    prop_oneof![
        prop::sample::select(&WORDS[..]).prop_map(str::to_owned),
        "\\PC{0,12}",
        "(/|\\.|\\.\\.|etc|ssl|private|\\.ssh|id_|home|x|é){0,12}",
    ]
}

fn operand() -> impl Strategy<Value = Value> {
    let scalar = prop_oneof![
        word().prop_map(Value::String),
        any::<i64>().prop_map(Value::from),
        (-2.0..10.0f64).prop_map(Value::from),
        any::<bool>().prop_map(Value::Bool),
        Just(Value::Null),
    ];
    prop_oneof![
        scalar.clone(),
        prop::collection::vec(scalar, 0..4).prop_map(Value::Array),
    ]
}

fn condition() -> impl Strategy<Value = Value> {
    (
        prop::sample::select(&FIELDS[..]),
        prop::sample::select(&OPERATORS[..]),
        operand(),
    )
        .prop_map(|(field, op, value)| json!({"field": field, "op": op, "value": value}))
}

fn event() -> impl Strategy<Value = TraceEvent> {
    let kind = prop::sample::select(
        &[
            "openat", "execve", "connect", "sendto", "rename", "socket", "setuid",
        ][..],
    );
    let text = (word(), word(), word(), word(), word());
    let number = (any::<u32>(), any::<i64>(), 0u32..5, any::<u16>(), 0u32..3);
    let entity = (0u32..5, 0u64..3, 0u64..10, 0i64..2_000_000_000_000);
    let other = (
        any::<Option<IpAddr>>(),
        any::<bool>(),
        any::<bool>(),
        0u32..4,
    );
    (kind, text, number, entity, other).prop_map(
        |(
            name,
            (comm, parent, filename, args, description),
            (flags, return_value, severity, port, category),
            (pid, start, cgroup, nanos),
            (address, verified, unresolved, action),
        )| TraceEvent {
            name,
            comm: comm.into(),
            parent_comm: parent.into(),
            filename: filename.into(),
            args: args.into(),
            description: description.into(),
            flags,
            return_value,
            severity: Severity::from_number(severity).unwrap_or_default(),
            port,
            category: [Category::FILE, Category::NETWORK, Category::PROCESS][category as usize % 3],
            pid,
            process_start_ns: start,
            cgroup_id: cgroup,
            timestamp: Timestamp::from_unix_nanos(nanos),
            address,
            exe_verified: verified,
            path_unresolved: unresolved,
            outcome_update: flags % 17 == 0,
            action: Action::from_number(action).unwrap_or_default(),
            uid: flags % 3,
            detail: flags % 5,
            ..TraceEvent::default()
        },
    )
}

/// A filter message with this body, signed as the control plane signs it.
fn message(body: &str) -> Vec<u8> {
    let revision = wafio_host_trace_rules::FORWARD_REVISION;
    let digest = ring::digest::digest(
        &ring::digest::SHA256,
        format!("{revision}\n{body}").as_bytes(),
    );
    let digest: String = digest.as_ref()[..16]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!(r#"{{"revision":{revision},"digest":"{digest}","filter":{body}}}"#).into_bytes()
}

fn filter() -> impl Strategy<Value = ForwardFilter> {
    let rule = (
        prop::sample::select(&["suppress", "escalate", "downgrade", "tag", "other"][..]),
        prop::collection::vec(condition(), 0..3),
        -2i64..8,
    );
    let stages = prop::collection::vec(prop::collection::vec(condition(), 0..3), 0..3);
    (prop::collection::vec(rule, 0..6), stages).prop_map(|(rules, stages)| {
        let rules: Vec<Value> = rules
            .into_iter()
            .enumerate()
            .map(|(index, (action, conditions, severity))| {
                json!({"id": index.to_string(), "action": action, "conditions": conditions,
                       "severity_override": severity})
            })
            .collect();
        let body = json!({"rules": rules, "correlation_stages": stages}).to_string();
        ForwardFilter::parse(&message(&body)).expect("a signed filter")
    })
}

fn chains() -> impl Strategy<Value = ChainTracker> {
    let stage = prop::collection::vec(
        prop_oneof![
            condition(),
            prop::sample::select(&["openat", "execve", "connect"][..])
                .prop_map(|name| json!({"field": "event_name", "op": "eq", "value": name})),
        ],
        1..3,
    );
    let chain = (any::<bool>(), prop::collection::vec(stage, 2..5));
    prop::collection::vec(chain, 0..4).prop_map(|chains| {
        let rules: Vec<Value> = chains
            .into_iter()
            .enumerate()
            .map(|(index, (per_process, stages))| {
                let stages: Vec<Value> = stages
                    .into_iter()
                    .map(|conditions| json!({"within": 60_000_000_000_u64, "conditions": conditions}))
                    .collect();
                json!({"id": index.to_string(), "name": "chain", "action": "kill", "max_span": 300_000_000_000_u64,
                       "entity": if per_process { "process" } else { "cgroup" }, "stages": stages})
            })
            .collect();
        let message = json!({"rules": rules}).to_string();
        ChainTracker::new(parse_kill_chains(message.as_bytes()).expect("a message").chains)
    })
}

proptest! {
    #[test]
    fn classification_is_total_and_repeatable(event in event()) {
        prop_assert_eq!(classify(&event), classify(&event));
    }

    #[test]
    fn verdicts_are_total_and_repeatable(filter in filter(), event in event(), in_container in any::<bool>()) {
        let container = in_container.then(ContainerInfo::default);
        let verdict = filter.decide(&event, container.as_ref());
        prop_assert_eq!(filter.decide(&event, container.as_ref()), verdict);
        prop_assert_eq!(filter.correlation_view(&event), filter.correlation_view(&event));
    }

    #[test]
    fn two_trackers_answer_the_same(tracker in chains(), events in prop::collection::vec(event(), 0..40)) {
        let mut first = ChainTracker::new(tracker.chains().to_vec());
        let mut second = tracker;
        let filter = ForwardFilter::default();
        for event in &events {
            if let Some(view) = filter.correlation_view(event) {
                let steps = first.observe(&view);
                prop_assert!(steps.len() <= first.chains().len());
                prop_assert_eq!(second.observe(&view), steps);
            }
        }
    }

    #[test]
    fn any_bytes_are_an_answer(bytes in prop::collection::vec(any::<u8>(), 0..200), text in "\\{[\\PC]{0,80}\\}") {
        for message in [&bytes[..], text.as_bytes()] {
            prop_assert_eq!(ForwardFilter::parse(message).err(), ForwardFilter::parse(message).err());
            prop_assert_eq!(parse_kill_chains(message).err(), parse_kill_chains(message).err());
        }
        // A body that is signed but hostile.
        let _ = ForwardFilter::parse(&message(&text));
    }
}

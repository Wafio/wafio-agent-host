mod revision;

use std::{fs, sync::Arc};

use serde::Deserialize;
use serde_json::{Value, json};
use wafio_host_golden::{assert_matches, load};

use super::*;
use crate::{
    classify::classify,
    test_events::{container, event, open},
};

#[derive(Deserialize)]
struct EventCase {
    name: String,
    event: Value,
    expected: Expected,
}

#[derive(Deserialize)]
struct Expected {
    verdict: String,
    rule_id: Option<String>,
    classified: Option<Value>,
    chain_event: Value,
}

/// Cases whose event the Rust types cannot hold, so only the verdict is compared.
const UNREPRESENTABLE: [&str; 3] = [
    // Severity 9: the type ends at critical.
    "severity beyond critical",
    // Text in place of an address, and an address with a zone.
    "address that is not one",
    "address with a zone",
];

fn check(filter: &ForwardFilter, case: &EventCase) {
    let name = &case.name;
    let event = event(&case.event);
    let container = container(&case.event);
    let (verdict, rule_id) = match filter.decide(&event, container.as_ref()) {
        Verdict::Send => ("send", None),
        Verdict::Suppressed { rule_id } => ("suppressed", Some(rule_id)),
        Verdict::NotStored { rule_id } => ("unstored", rule_id),
    };
    assert_eq!(
        (verdict, rule_id.as_ref()),
        (
            case.expected.verdict.as_str(),
            case.expected.rule_id.as_ref()
        ),
        "{name}"
    );
    if UNREPRESENTABLE.contains(&name.as_str()) {
        return;
    }

    if let Some(expected) = &case.expected.classified {
        let classified = classify(&event);
        let ruling = filter
            .rules
            .apply(&event, &assess(&event), container.as_ref());
        // The control plane marks the description of an event a rule moved; the agent sends none of that.
        let mark = match ruling.severity.cmp(&classified.severity) {
            std::cmp::Ordering::Less => " [downgraded]",
            std::cmp::Ordering::Greater => " [escalated]",
            std::cmp::Ordering::Equal => "",
        };
        let mut actual = json!({
            "suppressed": ruling.suppressed,
            "pre_rule_severity": classified.severity.number(),
            "severity": ruling.severity.number(),
            "severity_name": ruling.severity.name(),
            "description": format!("{}{mark}", classified.description),
            "filename": classified.filename,
            "args": classified.args,
            "stored": !ruling.suppressed && stored(&event, classified.severity, ruling.severity),
        });
        if let Some(rule_id) = ruling.rule_id {
            actual["matched_rule"] = rule_id.into();
        }
        assert_matches(name, expected, &actual);
    }

    // The golden view applies rules on the container, which the agent does not know yet at this point.
    if container.is_some() {
        return;
    }
    let view = filter.correlation_view(&event).map_or(Value::Null, |view| {
        json!({
            "event_name": view.name,
            "category": view.category.to_string(),
            "comm": view.comm,
            "parent_comm": view.parent_comm,
            "filename": view.filename,
            "addr": view.address.map(|address| address.to_string()).unwrap_or_default(),
            "exe_verified": view.exe_verified,
            "severity": view.severity.number(),
            "pid": view.pid,
            "process_start_ns": view.process_start_ns,
            "cgroup_id": view.cgroup_id,
        })
    });
    assert_matches(name, &case.expected.chain_event, &view);
}

#[test]
fn decides_the_golden_events() {
    #[derive(Deserialize)]
    struct Group {
        name: String,
        message: String,
        events: Vec<EventCase>,
    }
    let mut checked = 0;
    for group in load::<Vec<Group>>("forward_filters") {
        let filter = ForwardFilter::parse(group.message.as_bytes()).expect(&group.name);
        for case in &group.events {
            check(&filter, case);
            checked += 1;
        }
    }
    assert!(checked > 200);
}

#[test]
fn keeps_what_the_control_plane_keeps_of_a_new_host() {
    // The file is the message itself: the digest covers its bytes.
    let message = fs::read("tests/golden/new_host_forward_filter.json").expect("golden");
    let filter = ForwardFilter::parse(&message).expect("filter");
    let cases: Vec<EventCase> = load("new_host_events");
    assert!(cases.len() > 100);
    for case in &cases {
        check(&filter, case);
    }
}

#[test]
fn reads_the_golden_messages() {
    for case in load::<Vec<Value>>("forward_messages") {
        let name = case["name"].as_str().expect("name");
        let mut message = case["message"]
            .as_str()
            .expect("message")
            .as_bytes()
            .to_vec();
        if let Some(size) = case["pad_to_bytes_with_spaces"].as_u64() {
            message.resize(size as usize, b' ');
        }
        let stream = match ForwardFilter::parse(&message) {
            Ok(filter) => StreamFilter::Active(Arc::new(filter)),
            Err(refused) => StreamFilter::Refused(refused),
        };
        let actual = json!({"state": stream.state(), "digest": stream.digest()});
        assert_matches(name, &case["expected"], &actual);
    }
}

#[test]
fn a_stream_without_a_filter_names_none() {
    let stream = StreamFilter::default();
    assert_eq!((stream.state(), stream.digest()), (FilterState::Off, ""));
}

#[test]
fn a_body_that_cannot_be_read_keeps_its_digest() {
    for filter in [r#"{"rules":7}"#, r#"{"correlation_stages":{}}"#, "7"] {
        let digest = digest_of(i64::from(FORWARD_REVISION), filter);
        let message =
            format!(r#"{{"revision":{FORWARD_REVISION},"digest":"{digest}","filter":{filter}}}"#);
        assert_eq!(
            ForwardFilter::parse(message.as_bytes()).err(),
            Some(FilterError::Invalid {
                digest: Some(digest)
            }),
            "{filter}"
        );
    }
}

#[test]
fn without_a_filter_the_control_planes_own_rules_of_storage_apply() {
    let filter = ForwardFilter::default();
    let noise = open("app", "/usr/lib/libc.so.6");
    assert_eq!(
        filter.decide(&noise, None),
        Verdict::NotStored { rule_id: None }
    );
    let update = TraceEvent {
        outcome_update: true,
        ..noise.clone()
    };
    assert_eq!(filter.decide(&update, None), Verdict::Send);
    assert!(filter.correlation_view(&update).is_none());
    let acted_on = TraceEvent {
        action: Action::Kill,
        ..noise
    };
    assert_eq!(filter.decide(&acted_on, None), Verdict::Send);
}

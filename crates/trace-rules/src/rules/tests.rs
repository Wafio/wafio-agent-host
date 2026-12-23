use serde_json::{Value, json};
use wafio_host_model::trace::Category;

use super::*;
use crate::{classify::assess, test_events::open};

fn rules(specs: Value) -> RuleSet {
    let specs: Vec<RuleSpec> = serde_json::from_value(specs).expect("rules");
    RuleSet::compile(specs)
}

/// Whether one suppress rule with this condition drops the event.
fn holds(condition: &Value, event: &TraceEvent, container: Option<&ContainerInfo>) -> bool {
    let rules = rules(json!([{"id": "match", "action": "suppress", "conditions": [condition]}]));
    let ruling = rules.apply(event, &assess(event), container);
    assert_eq!(ruling.suppressed, ruling.rule_id == Some("match"));
    ruling.suppressed
}

fn sample() -> (TraceEvent, ContainerInfo) {
    let event = TraceEvent {
        parent_comm: "systemd".into(),
        grandparent_comm: "init".into(),
        category: Category::FILE,
        address: "127.0.0.1".parse().ok(),
        severity: Severity::Medium,
        port: 443,
        uid: 1000,
        gid: 1001,
        address_family: 2,
        flags: 2,
        detail: 4,
        return_value: 7,
        args: "-x".into(),
        ..open("postgres", "/srv/data")
    };
    let container = ContainerInfo {
        image: "postgres:16".into(),
        name: "db".into(),
        ..ContainerInfo::default()
    };
    (event, container)
}

#[test]
fn every_operator_reads_every_string_field() {
    let (event, container) = sample();
    for (field, value) in [
        ("comm", "postgres"),
        ("parent_comm", "systemd"),
        ("grandparent_comm", "init"),
        ("event_name", "openat"),
        ("category", "file"),
        ("filename", "/srv/data"),
        ("addr", "127.0.0.1"),
        ("container_image", "postgres:16"),
        ("container_name", "db"),
    ] {
        let first = &value[..1];
        let glob = if field == "filename" {
            "/srv/*".to_owned()
        } else {
            format!("{first}*")
        };
        for (op, operand, expected) in [
            ("eq", json!(value), true),
            ("eq", json!("unrelated"), false),
            ("neq", json!("unrelated"), true),
            ("neq", json!(value), false),
            ("in", json!(["unrelated", value]), true),
            ("in", json!(["unrelated"]), false),
            ("not_in", json!(["unrelated"]), true),
            ("not_in", json!([value]), false),
            ("contains", json!(first), true),
            ("contains", json!("unrelated"), false),
            ("starts_with", json!(first), true),
            ("starts_with", json!("unrelated"), false),
            ("starts_with_any", json!(["unrelated", first]), true),
            ("starts_with_any", json!(["unrelated"]), false),
            ("glob", json!(glob), true),
            ("glob", json!("unrelated*"), false),
        ] {
            let condition = json!({"field": field, "op": op, "value": operand});
            assert_eq!(
                holds(&condition, &event, Some(&container)),
                expected,
                "{condition}"
            );
        }
    }
}

#[test]
fn every_operator_reads_every_numeric_field() {
    let (event, _) = sample();
    for (field, value) in [
        ("severity", 2),
        ("port", 443),
        ("uid", 1000),
        ("gid", 1001),
        ("addr_family", 2),
        ("flags", 2),
        ("detail", 4),
        ("ret_val", 7),
    ] {
        for (op, operand, expected) in [
            ("eq", json!(value), true),
            ("eq", json!(value + 1), false),
            ("neq", json!(value + 1), true),
            ("neq", json!(value), false),
            ("in", json!([value, value + 1]), true),
            ("in", json!([value + 1]), false),
            ("not_in", json!([value + 1]), true),
            ("not_in", json!([value]), false),
            ("gte", json!(value), true),
            ("gte", json!(value + 1), false),
            ("lte", json!(value), true),
            ("lte", json!(value - 1), false),
        ] {
            let condition = json!({"field": field, "op": op, "value": operand});
            assert_eq!(holds(&condition, &event, None), expected, "{condition}");
        }
    }
}

#[test]
fn flags_and_booleans() {
    let (event, container) = sample();
    for (field, op, operand, expected) in [
        ("flags", "bit_and", json!(2), true),
        ("flags", "bit_none", json!(1), true),
        ("detail", "bit_and", json!(4), true),
        ("detail", "bit_none", json!(2), true),
        ("is_container", "eq", json!(true), true),
        ("is_container", "eq", json!(false), false),
        ("is_container", "neq", json!(false), true),
        ("is_container", "neq", json!(true), false),
        ("is_container", "in", json!([false, true]), true),
        ("is_container", "in", json!([false]), false),
        ("is_container", "not_in", json!([false]), true),
        ("is_container", "not_in", json!([true]), false),
        ("exe_verified", "eq", json!(false), true),
    ] {
        let condition = json!({"field": field, "op": op, "value": operand});
        assert_eq!(
            holds(&condition, &event, Some(&container)),
            expected,
            "{condition}"
        );
    }
    // The mask of a read without create or truncate.
    for (flags, read_only) in [
        (0, true),
        (0x8_0000, true),
        (1, false),
        (2, false),
        (0x201, false),
        (0x200, false),
        (0x40, false),
    ] {
        let event = TraceEvent {
            flags,
            ..TraceEvent::default()
        };
        let condition = json!({"field": "flags", "op": "bit_none", "value": 579});
        assert_eq!(holds(&condition, &event, None), read_only, "{flags:x}");
    }
}

#[test]
fn a_condition_that_cannot_be_read_never_matches() {
    let (event, container) = sample();
    for (field, op, operand) in [
        ("comm", "not_in", json!("bash,sh")),
        ("comm", "not_in", json!([])),
        ("comm", "in", json!(["postgres", 1])),
        ("comm", "neq", json!(5)),
        ("comm", "neq", Value::Null),
        ("comm", "regex", json!("postgres")),
        ("comm", "gte", json!(1)),
        ("typo", "neq", json!("anything")),
        ("severity", "gte", json!("high")),
        ("severity", "neq", json!(5)),
        ("severity", "neq", json!(1.5)),
        ("port", "neq", json!(65_536)),
        ("uid", "neq", json!(-1)),
        ("uid", "starts_with_any", json!([1])),
        ("uid", "contains", json!("1")),
        ("uid", "bit_and", json!(1)),
        ("ret_val", "gte", json!(-1)),
        ("ret_val", "gte", json!("0")),
        ("ret_val", "bit_and", json!(1)),
        ("flags", "bit_and", json!("two")),
        ("flags", "bit_and", json!(9.3e18)),
        ("flags", "bit_and", json!(u64::MAX)),
        ("flags", "bit_and", json!("1e30")),
        ("flags", "eq", json!("NaN")),
        ("flags", "in", json!(["2"])),
        ("filename", "glob", json!("[")),
        ("filename", "starts_with_any", json!("/srv/")),
        ("exe_verified", "starts_with_any", json!([true])),
        ("is_container", "eq", json!("true")),
    ] {
        let condition = json!({"field": field, "op": op, "value": operand});
        assert!(!holds(&condition, &event, Some(&container)), "{condition}");
    }
}

#[test]
fn numbers_stored_as_text_are_still_read() {
    let (event, _) = sample();
    for (field, op, operand) in [
        ("flags", "eq", "2"),
        ("flags", "bit_and", "2"),
        ("uid", "gte", "1e3"),
        ("severity", "eq", "2"),
    ] {
        let condition = json!({"field": field, "op": op, "value": operand});
        assert!(holds(&condition, &event, None), "{condition}");
    }
}

#[test]
fn the_first_rule_that_reads_and_matches_wins() {
    let (event, _) = sample();
    let postgres = json!({"field": "comm", "op": "eq", "value": "postgres"});
    let nginx = json!({"field": "comm", "op": "eq", "value": "nginx"});
    let rule = |id: &str, action: &str, conditions: Value| json!({"id": id, "action": action, "conditions": conditions, "severity_override": 1});
    for (list, winner) in [
        (json!([]), None),
        (json!([rule("empty", "suppress", json!([]))]), None),
        (
            json!([
                rule("miss", "suppress", json!([nginx])),
                rule("first", "suppress", json!([postgres])),
                rule("second", "suppress", json!([postgres])),
            ]),
            Some("first"),
        ),
        (
            json!([
                rule("miss", "suppress", json!([postgres, nginx])),
                rule(
                    "invalid",
                    "suppress",
                    json!([postgres, {"field": "flags", "op": "glob", "value": "*"}])
                ),
                rule("unknown", "drop", json!([postgres])),
                rule("null", "suppress", json!([postgres, null])),
                rule("lower", "downgrade", json!([postgres])),
            ]),
            Some("lower"),
        ),
    ] {
        let rules = rules(list);
        assert_eq!(rules.apply(&event, &assess(&event), None).rule_id, winner);
    }
}

#[test]
fn a_rule_moves_the_severity_in_its_own_direction_only() {
    for (action, initial, to, expected) in [
        ("escalate", 4, 2, 4),
        ("escalate", 1, 3, 3),
        ("downgrade", 0, 2, 0),
        ("downgrade", 4, 1, 1),
        ("tag", 3, 0, 3),
        ("escalate", 1, 9, 4),
    ] {
        let rules = rules(json!([{
            "id": "rule", "action": action, "severity_override": to,
            "conditions": [{"field": "event_name", "op": "eq", "value": "openat"}],
        }]));
        let event = TraceEvent {
            severity: Severity::from_number(initial).expect("a severity"),
            ..open("app", "/x")
        };
        let ruling = rules.apply(&event, &assess(&event), None);
        assert_eq!(ruling.rule_id, Some("rule"));
        assert_eq!(
            ruling.severity.number(),
            expected,
            "{action} {initial} {to}"
        );
    }
}

#[test]
fn an_event_the_kernel_acted_on_meets_no_rule() {
    let rules = rules(json!([{
        "id": "quiet", "action": "suppress",
        "conditions": [{"field": "comm", "op": "eq", "value": "postgres"}],
    }]));
    for action in [Action::Alert, Action::Kill, Action::Simulate] {
        let event = TraceEvent {
            action,
            ..open("postgres", "/etc/passwd")
        };
        let ruling = rules.apply(&event, &assess(&event), None);
        assert!(!ruling.suppressed && ruling.rule_id.is_none());
    }
}

#[test]
fn a_rule_on_args_must_name_the_rename() {
    let directory = "/var/lib/wafio-waf-agent/tls/";
    let on_args = json!({"field": "args", "op": "starts_with", "value": directory});
    let rename = json!({"field": "event_name", "op": "eq", "value": "rename"});
    let other = json!({"field": "comm", "op": "eq", "value": "x"});
    let event = TraceEvent {
        name: "rename",
        comm: "x".into(),
        filename: "/a".into(),
        args: "/var/lib/wafio-waf-agent/tls/b".into(),
        ..TraceEvent::default()
    };
    let applies = |conditions: Value| {
        let rules = rules(json!([{"id": "r", "action": "suppress", "conditions": conditions}]));
        rules.apply(&event, &assess(&event), None).suppressed
    };
    assert!(applies(json!([rename, on_args])));
    assert!(applies(json!([on_args, other, rename])));
    assert!(applies(json!([other])));
    for conditions in [
        json!([on_args]),
        json!([on_args, {"field": "event_name", "op": "neq", "value": "execve"}]),
        json!([on_args, {"field": "event_name", "op": "in", "value": ["rename"]}]),
        json!([on_args, {"field": "filename", "op": "neq", "value": "rename"}]),
    ] {
        assert!(!applies(conditions.clone()), "{conditions}");
    }

    let inside = format!("{directory}a");
    for (to, matches) in [
        (format!("{directory}b"), true),
        ("/tmp/a".to_owned(), false),
        (format!("{directory}../../x"), false),
        ("/var/lib/wafio-waf-agent/tls-old/a".to_owned(), false),
        (String::new(), false),
    ] {
        let event = TraceEvent {
            args: to.clone().into(),
            filename: inside.clone().into(),
            ..event.clone()
        };
        let rules =
            rules(json!([{"id": "r", "action": "suppress", "conditions": [rename, on_args]}]));
        let ruling = rules.apply(&event, &assess(&event), None);
        assert_eq!(ruling.suppressed, matches, "{to}");
    }
}

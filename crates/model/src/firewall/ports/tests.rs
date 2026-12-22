use serde::Deserialize;
use serde_json::{Value, json};
use wafio_host_golden::{assert_matches, load};

use super::*;

#[derive(Deserialize)]
struct Rule {
    name: String,
    now: Timestamp,
    base: PortPolicy,
    rule: PortPolicy,
    expected: Value,
}

#[test]
fn golden_port_rules() {
    for case in load::<Vec<Rule>>("port_rules") {
        let key = case.rule.key();
        let mut canonical = case.rule.clone();
        canonical.proto.clone_from(&key.proto);
        canonical.direction.clone_from(&key.direction);
        let deadline = case.rule.deadline(case.now);
        let mut actual = json!({
            "canonical": canonical,
            "same_key_as_base": key == case.base.key(),
            "expired": deadline.is_some_and(|at| at <= case.now),
        });
        if let Some(deadline) = deadline {
            actual["deadline"] = json!(deadline);
        }
        assert_matches(&case.name, &case.expected, &actual);
    }
}

#[test]
fn a_refused_rule_names_its_slot_without_repeating_long_input() {
    let rule = PortPolicy {
        port: 22,
        proto: "x".repeat(4096),
        action: "allow".into(),
        ..PortPolicy::default()
    };
    let detail = rule.check().unwrap_err().detail;
    let echoed = format!("{}…", "x".repeat(16));
    assert_eq!(
        detail,
        format!(
            "invalid port rule: port rule 22/{echoed}/: protocol \"{echoed}\" is not tcp, udp or any"
        )
    );
}

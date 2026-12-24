use std::collections::BTreeMap;

use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};
use wafio_host_golden::load;

use super::*;

/// The golden file also holds the tables of the firewall.
fn table<T: DeserializeOwned>(name: &str) -> T {
    #[derive(Deserialize)]
    struct Table {
        name: String,
        expected: Value,
    }
    let table = load::<Vec<Table>>("tables")
        .into_iter()
        .find(|table| table.name == name)
        .unwrap_or_else(|| panic!("no table {name}"));
    serde_json::from_value(table.expected).unwrap()
}

#[test]
fn event_kinds_and_categories_are_those_of_the_control_plane() {
    #[derive(Deserialize)]
    struct Kind {
        id: u32,
        name: String,
        category_bits: u8,
        description: String,
    }
    let mut categories: Vec<(u8, String)> = table::<BTreeMap<String, u8>>("categories")
        .into_iter()
        .map(|(name, bit)| (bit, name))
        .collect();
    categories.sort_unstable();
    let joined = |bits: u8| {
        let names: Vec<&str> = categories
            .iter()
            .filter(|(bit, _)| bits & bit != 0)
            .map(|(_, name)| name.as_str())
            .collect();
        names.join(",")
    };
    for (_, name) in &categories {
        assert_eq!(&Category::from_name(name).unwrap().to_string(), name);
    }

    let kinds: Vec<Kind> = table("event_types");
    assert_eq!(kinds.len(), EVENT_KINDS.len());
    for (expected, kind) in kinds.iter().zip(&EVENT_KINDS) {
        assert_eq!(
            (kind.id, kind.name, kind.description),
            (
                expected.id,
                expected.name.as_str(),
                expected.description.as_str()
            )
        );
        assert_eq!(
            kind.category.to_string(),
            joined(expected.category_bits),
            "{}",
            kind.name
        );
    }
}

#[test]
fn severities_and_actions_have_the_numbers_of_the_control_plane() {
    let severities: BTreeMap<String, u32> = table("severities");
    assert_eq!(severities.len(), 5);
    assert_eq!(Severity::from_number(5), None);
    for (name, number) in severities {
        let severity = Severity::from_number(number).unwrap();
        assert_eq!(severity.name(), name);
        assert_eq!(Severity::from_name(&name.to_uppercase()), Some(severity));
    }
    for (name, number) in table::<BTreeMap<String, u32>>("actions") {
        if name == "block" {
            // A number of the control plane only.
            assert_eq!(Action::from_number(number), None);
            assert_eq!(Action::from_policy_text(&name), Action::Alert);
        } else {
            assert_eq!(Action::from_number(number).unwrap().name(), name);
            assert_eq!(Action::from_policy_text(&name).number(), number);
        }
    }
}

#[test]
fn builtin_keep_names_and_report_names_are_those_of_the_control_plane() {
    #[derive(Debug, Deserialize, PartialEq)]
    struct Keep {
        name: String,
        flags: u8,
    }
    let mut actual: Vec<Keep> = KeepNames::builtin()
        .iter()
        .map(|(name, flags)| Keep {
            name: name.to_owned(),
            flags,
        })
        .collect();
    actual.sort_by(|a, b| a.name.cmp(&b.name));
    assert_eq!(actual, table::<Vec<Keep>>("keep_names"));

    assert_eq!(
        table::<Vec<String>>("agent_report_names"),
        [EVENTS_LOST, EVENTS_SHED]
    );
}

#[test]
fn a_log_entry_leaves_out_what_is_empty() {
    let mut entry = EnforcementEntry {
        timestamp: crate::Timestamp::from_unix_nanos(1_000_000_000),
        policy_id: 5,
        policy_name: "p".into(),
        action: Action::Kill,
        success: false,
        failure_reason: String::new(),
        mode: EnforcementMode::DeferredOutcome,
        event: TraceEvent::default(),
        mitre_technique_id: String::new(),
        mitre_technique_name: String::new(),
        mitre_tactic: String::new(),
        severity: String::new(),
        tags: Vec::new(),
    };
    let mut expected = json!({
        "timestamp": "1970-01-01T00:00:01Z", "policy_id": 5, "policy_name": "p", "action": "kill",
        "success": false, "mode": "deferred_outcome", "event": TraceEvent::default(),
    });
    assert_eq!(serde_json::to_value(&entry).unwrap(), expected);

    (entry.failure_reason, entry.severity) = ("r".into(), "high".into());
    (entry.mitre_technique_id, entry.mitre_technique_name) = ("i".into(), "n".into());
    (entry.mitre_tactic, entry.tags) = ("t".into(), vec!["x".into()]);
    for (key, value) in [
        ("failure_reason", json!("r")),
        ("severity", json!("high")),
        ("mitre_technique_id", json!("i")),
        ("mitre_technique_name", json!("n")),
        ("mitre_tactic", json!("t")),
        ("tags", json!(["x"])),
    ] {
        expected[key] = value;
    }
    assert_eq!(serde_json::to_value(&entry).unwrap(), expected);
}

#[test]
fn an_open_that_waited_is_judged_by_its_return() {
    let at = |monotonic_ns, returned_ns| {
        let mut observed = Observed::from(TraceEvent {
            monotonic_ns,
            ..TraceEvent::default()
        });
        observed.marks.returned_ns = returned_ns;
        observed.judged_at()
    };
    assert_eq!((at(5, 0), at(5, 9)), (5, 9));
}

#[test]
fn policies_with_standard_coverage_see_the_event_as_it_read_before() {
    let named = |name: &str| TraceEvent {
        filename: name.into(),
        ..TraceEvent::default()
    };
    let mut observed = Observed::from(named("/etc/passwd"));
    assert_eq!(observed.standard(), Some(&named("/etc/passwd")));
    observed.standard = StandardView::Changed(Box::new(named("passwd")));
    assert_eq!(observed.standard(), Some(&named("passwd")));
    observed.standard = StandardView::Hidden;
    assert_eq!(observed.standard(), None);
}

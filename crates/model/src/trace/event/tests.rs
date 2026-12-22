use super::*;
use crate::trace::event_kind;

fn open_event() -> TraceEvent {
    let kind = event_kind(3).unwrap();
    TraceEvent {
        id: "boot:7:42:3".into(),
        process_start_ns: 9_007_199_254_740_993,
        signal_outcome: Some(SignalOutcome::Accepted),
        activity_outcome: ActivityOutcome::Success,
        timestamp: Timestamp::from_unix_nanos(1_797_563_045_500_000_000),
        cgroup_id: 11,
        pid: 42,
        tid: 42,
        parent_pid: 1,
        kind: kind.id,
        name: kind.name,
        category: kind.category,
        severity: Severity::High,
        comm: "cat".into(),
        filename: "/etc/shadow".into(),
        address: Some([203, 0, 113, 7].into()),
        description: "Opened /etc/shadow".into(),
        action: Action::Kill,
        policy_id: 5,
        ..TraceEvent::default()
    }
}

/// The keys and their order are those of every released agent.
#[test]
fn json_has_the_wire_names_in_order() {
    let head = concat!(
        r#"{"event_id":"boot:7:42:3","process_start_ns":"9007199254740993","signal_outcome":"accepted","#,
        r#""activity_outcome":"success","timestamp":"2026-12-18T03:04:05.5Z","timestamp_ns":1797563045500000000,"#,
        r#""cgroup_id":11,"pid":42,"tid":42,"ppid":1,"uid":0,"gid":0,"event_type":3,"event_name":"openat","#,
        r#""category":"file","severity":3,"severity_name":"high","comm":"cat","filename":"/etc/shadow","#,
        r#""addr":"203.0.113.7","description":"Opened /etc/shadow","action":2,"action_name":"kill","policy_id":5"#,
    );
    let event = open_event();
    assert_eq!(serde_json::to_string(&event).unwrap(), format!("{head}}}"));

    let container = ContainerInfo {
        id: "0123456789ab".into(),
        name: "web".into(),
        privileged: true,
        ..ContainerInfo::default()
    };
    let record = EventRecord {
        event: &event,
        container: Some(&container),
    };
    assert_eq!(
        serde_json::to_string(&record).unwrap(),
        format!(
            r#"{head},"container_id":"0123456789ab","container_name":"web","is_container":true,"is_privileged":true}}"#
        )
    );
}

#[test]
fn an_empty_event_keeps_the_required_fields() {
    let json = serde_json::to_value(TraceEvent::default()).unwrap();
    let keys: Vec<_> = json.as_object().unwrap().keys().cloned().collect();
    let mut expected = vec![
        "activity_outcome",
        "timestamp",
        "timestamp_ns",
        "cgroup_id",
        "pid",
        "tid",
        "ppid",
        "uid",
        "gid",
        "event_type",
        "event_name",
        "category",
        "severity",
        "severity_name",
        "comm",
        "action",
        "action_name",
    ];
    expected.sort_unstable();
    assert_eq!(keys, expected);
}

#[test]
fn kinds_are_found_by_id() {
    for (at, kind) in crate::trace::EVENT_KINDS.iter().enumerate() {
        assert_eq!(kind.id as usize, at + 1);
        assert_eq!(event_kind(kind.id), Some(kind));
    }
    assert_eq!(event_kind(0), None);
    assert_eq!(event_kind(32), None);
    assert_eq!(
        event_kind(16).unwrap().category.to_string(),
        "security,container"
    );
    assert_eq!(Category::default().to_string(), "unknown");
}

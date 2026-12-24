//! Builds model values from the JSON of a golden, so that the agent encodes them again.

use std::{borrow::Cow, sync::Arc};

use serde_json::Value;
use wafio_host_model::{
    Timestamp,
    firewall::{FirewallEvent, FirewallMetrics},
    trace::{
        Action, ActivityOutcome, Category, ContainerInfo, EnforcementEntry, EnforcementMode,
        QueueClass, Severity, SignalOutcome, TraceEvent,
    },
};

use crate::TraceRecord;

fn text(value: &Value, key: &str) -> Box<str> {
    value[key].as_str().unwrap_or_default().into()
}

fn number<T: TryFrom<u64> + Default>(value: &Value, key: &str) -> T {
    T::try_from(value[key].as_u64().unwrap_or(0)).unwrap_or_default()
}

fn flag(value: &Value, key: &str) -> bool {
    value[key].as_bool().unwrap_or(false)
}

fn instant(value: &Value) -> Timestamp {
    let text = value.as_str().expect("timestamp");
    assert_eq!(text, "2025-01-02T03:04:05Z", "the only time of the goldens");
    Timestamp::from_unix_nanos(1_735_787_045_000_000_000)
}

pub(super) fn event(value: &Value) -> TraceEvent {
    let name: &'static str = String::from(text(value, "event_name")).leak();
    TraceEvent {
        id: text(value, "event_id"),
        outcome_update: flag(value, "outcome_update"),
        process_start_ns: value["process_start_ns"]
            .as_str()
            .map_or(0, |ns| ns.parse().expect("ns")),
        signal_outcome: value["signal_outcome"].as_str().map(|outcome| {
            assert_eq!(outcome, "accepted");
            SignalOutcome::Accepted
        }),
        signal_error: number::<u32>(value, "signal_error") as i32,
        activity_outcome: match value["activity_outcome"].as_str() {
            Some("attempt") => ActivityOutcome::Attempt,
            other => panic!("unexpected outcome {other:?}"),
        },
        timestamp: Timestamp::from_unix_nanos(value["timestamp_ns"].as_i64().expect("ns")),
        cgroup_id: number(value, "cgroup_id"),
        pid: number(value, "pid"),
        tid: number(value, "tid"),
        parent_pid: number(value, "ppid"),
        uid: number(value, "uid"),
        gid: number(value, "gid"),
        kind: number(value, "event_type"),
        name,
        category: Category::from_name(&text(value, "category")).expect("category"),
        severity: Severity::from_number(number(value, "severity")).expect("severity"),
        comm: text(value, "comm"),
        filename: text(value, "filename"),
        args: text(value, "args"),
        cwd: text(value, "cwd"),
        path_unresolved: flag(value, "path_unresolved"),
        args_unreadable: flag(value, "args_unreadable"),
        exe_verified: flag(value, "exe_verified"),
        flags: number(value, "flags"),
        return_value: value["ret_val"].as_i64().unwrap_or(0),
        detail: number(value, "detail"),
        port: number(value, "port"),
        address_family: number(value, "addr_family"),
        address: value["addr"]
            .as_str()
            .map(|addr| addr.parse().expect("addr")),
        description: Cow::Owned(text(value, "description").into()),
        action: Action::from_number(number(value, "action")).expect("action"),
        policy_id: number(value, "policy_id"),
        parent_comm: text(value, "parent_comm"),
        grandparent_comm: text(value, "grandparent_comm"),
        ..TraceEvent::default()
    }
}

pub(super) fn record(value: &Value) -> TraceRecord {
    let container = value.get("container_id").map(|_| {
        Arc::new(ContainerInfo {
            id: text(value, "container_id"),
            image: text(value, "container_image"),
            name: text(value, "container_name"),
            privileged: flag(value, "is_privileged"),
            pod: text(value, "k8s_pod"),
            namespace: text(value, "k8s_namespace"),
            service_account: text(value, "k8s_service_account"),
        })
    });
    TraceRecord {
        event: Arc::new(event(value)),
        class: QueueClass::Significant,
        container,
    }
}

pub(super) fn firewall_event(value: &Value) -> FirewallEvent {
    let leak = |key| -> &'static str { String::from(text(value, key)).leak() };
    FirewallEvent {
        timestamp: instant(&value["timestamp"]),
        src_ip: text(value, "src_ip").parse().expect("src_ip"),
        dst_ip: text(value, "dst_ip").parse().expect("dst_ip"),
        src_port: number(value, "src_port"),
        dst_port: number(value, "dst_port"),
        proto: Cow::Borrowed(leak("proto")),
        action: Cow::Borrowed(leak("action")),
        reason: Cow::Borrowed(leak("reason")),
        tcp_flags: text(value, "tcp_flags"),
        icmp_type: serde_json::from_value(value["icmp_type"].clone()).expect("icmp_type"),
        pkt_len: number(value, "pkt_len"),
        rule_id: number(value, "rule_id"),
        geo_mode: leak("geo_mode"),
    }
}

pub(super) fn metrics(value: &Value) -> FirewallMetrics {
    let count = |key| number::<u64>(value, key);
    let rate = |key: &str| value[key].as_f64().expect("rate");
    FirewallMetrics {
        rx_packets: count("rx_packets"),
        rx_bytes: count("rx_bytes"),
        tx_packets: count("tx_packets"),
        tx_bytes: count("tx_bytes"),
        dropped_packets: count("dropped_packets"),
        dropped_bytes: count("dropped_bytes"),
        ratelimited_packets: count("ratelimited_packets"),
        synflood_drops: count("synflood_drops"),
        blocklist_drops: count("blocklist_drops"),
        allowlist_passes: count("allowlist_passes"),
        geoblock_drops: count("geoblock_drops"),
        conntrack_entries: count("conntrack_entries"),
        port_scan_drops: count("port_scan_drops"),
        port_policy_drops: count("port_policy_drops"),
        egress_ip_drops: count("egress_ip_drops"),
        pps: rate("pps"),
        bps: rate("bps"),
        drop_rate_pct: rate("drop_rate_pct"),
        timestamp: instant(&value["timestamp"]),
        would_drop_packets: count("would_drop_packets"),
        would_drop_bytes: count("would_drop_bytes"),
        state_table_full: count("state_table_full"),
        packet_parse_failures: count("packet_parse_failures"),
        syn_pressure_drops: count("syn_pressure_drops"),
    }
}

pub(super) fn enforcement(value: &Value) -> EnforcementEntry {
    let string = |key| String::from(text(value, key));
    let action = string("action");
    EnforcementEntry {
        timestamp: Timestamp::from_unix_nanos(value["event"]["timestamp_ns"].as_i64().expect("ns")),
        policy_id: number(value, "policy_id"),
        policy_name: string("policy_name"),
        action: Action::from_policy_text(&action),
        success: flag(value, "success"),
        failure_reason: string("failure_reason"),
        mode: match string("mode").as_str() {
            "userspace" => EnforcementMode::Userspace,
            other => panic!("unexpected mode {other}"),
        },
        event: event(&value["event"]),
        mitre_technique_id: string("mitre_technique_id"),
        mitre_technique_name: string("mitre_technique_name"),
        mitre_tactic: string("mitre_tactic"),
        severity: string("severity"),
        tags: value["tags"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|tag| tag.as_str().expect("tag").into())
            .collect(),
    }
}

/// The goldens fill some typed fields with their own names, and use an outcome no
/// probe reports. Both sides of a comparison take the same stand-ins.
pub(super) fn typed(value: &mut Value) {
    match value {
        Value::Array(items) => items.iter_mut().for_each(typed),
        Value::Object(fields) => {
            if fields
                .get("timestamp")
                .is_some_and(|time| time == "timestamp")
            {
                // An enforcement entry has the time of its event, written as nanoseconds there.
                fields.insert("timestamp".into(), "1970-01-01T00:00:00.000000017Z".into());
            }
            if let Some(Value::Object(event)) = fields.get_mut("event") {
                // The log entry of the model carries no container.
                event.retain(|key, _| {
                    !key.starts_with("container_")
                        && !key.starts_with("k8s_")
                        && !key.starts_with("is_")
                });
            }
            for (key, field) in fields.iter_mut() {
                let stand_in: Option<Value> = match (key.as_str(), &*field) {
                    ("src_ip", Value::String(text)) if text == key => Some("192.0.2.10".into()),
                    ("dst_ip", Value::String(text)) if text == key => Some("192.0.2.11".into()),
                    ("addr", Value::String(text)) if text == key => Some("192.0.2.12".into()),
                    ("action", Value::String(text)) if text == key => Some("alert".into()),
                    ("mode", Value::String(text)) if text == key => Some("userspace".into()),
                    ("category", Value::String(text)) if text == key => Some("process".into()),
                    ("signal_outcome", Value::String(text)) if text == key => {
                        Some("accepted".into())
                    }
                    ("activity_outcome", Value::String(_)) => Some("attempt".into()),
                    ("action", Value::Number(number)) if number.as_u64() == Some(43) => {
                        Some(2.into())
                    }
                    ("action_name", Value::String(text)) if text == key => Some("kill".into()),
                    ("severity", Value::Number(number)) if number.as_u64() == Some(27) => {
                        Some(3.into())
                    }
                    ("severity_name", Value::String(text)) if text == key => Some("high".into()),
                    _ => None,
                };
                match stand_in {
                    Some(stand_in) => *field = stand_in,
                    None => typed(field),
                }
            }
        }
        _ => {}
    }
}

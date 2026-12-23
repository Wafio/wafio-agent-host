//! The goldens of the pure parts: cadence, retention, encodings, addresses.

use std::{collections::BTreeMap, io::Read, net::IpAddr, time::Duration};

use flate2::read::GzDecoder;
use serde::Deserialize;
use serde_json::{Map, Value, json, value::RawValue};
use tokio::time::Instant;
use wafio_host_golden::{assert_matches, load};
use wafio_host_trace_rules::ForwardReport;

use super::{
    fakes::{event, record},
    model::enforcement,
};
use crate::{
    BatchCounts, FastBatch, backoff, demand,
    demand::Demand,
    dial,
    endpoint::{MAX_ENDPOINTS, Server},
    retention::{LIMITS, Limits, Retention},
    rule_stats::{FULL_EVERY, RuleLists, RuleStatsDelta},
    send,
    wire::gzip_member,
};

/// What the control plane accepts, to check the members the agent builds.
const MAX_BATCH_BYTES: usize = 8 << 20;

pub(super) fn declared_size(member: &[u8]) -> Option<usize> {
    let trailer = member.last_chunk::<4>().filter(|_| member.len() >= 18)?;
    let declared = u32::from_le_bytes(*trailer) as usize;
    (declared <= MAX_BATCH_BYTES && declared <= gzip_member::MAX_RATIO * member.len())
        .then_some(declared)
}

pub(super) fn inflate(member: &[u8], size: usize) -> Option<Vec<u8>> {
    let mut decoder = GzDecoder::new(member);
    let mut body = vec![0; size];
    decoder.read_exact(&mut body).ok()?;
    matches!(decoder.read(&mut [0]), Ok(0)).then_some(body)
}

fn ms(value: u64) -> Duration {
    Duration::from_millis(value)
}

/// Runs `actual` on every case and compares with what the Go agent produced.
pub(super) fn each(file: &str, mut actual: impl FnMut(&str, &Value) -> Value) {
    for case in load::<Vec<Value>>(file) {
        let name = case["name"].as_str().expect("name");
        assert_matches(name, &case["expected"], &actual(name, &case));
    }
}

fn input<T: for<'de> Deserialize<'de>>(case: &Value) -> T {
    serde_json::from_value(case["input"].clone()).expect("golden input")
}

#[test]
fn members() {
    each("members", |_, case| {
        let text = case["member_hex"].as_str().expect("member");
        let member: Vec<u8> = (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex"))
            .collect();
        let declared = declared_size(&member);
        let body = declared.and_then(|size| inflate(&member, size));
        let mut actual = json!({
            "declared_ok": declared.is_some(),
            "declared": declared.unwrap_or(0),
            "inflate_ok": body.is_some(),
        });
        if let Some(body) = body.filter(|body| !body.is_empty()) {
            actual["body"] = String::from_utf8_lossy(&body).into_owned().into();
        }
        actual
    });
}

#[test]
fn encoded_members() {
    each("encode", |name, case| {
        let pattern = case["pattern"].as_str().expect("pattern");
        let repeat = case["repeat"].as_u64().expect("repeat") as usize;
        let body = pattern.repeat(repeat).into_bytes();
        let member = gzip_member::encode(&body).expect("a member");
        let min = body.len().div_ceil(gzip_member::MAX_RATIO);
        assert!(member.bytes.len() >= min, "{name}");
        let accepted = declared_size(&member.bytes)
            .and_then(|size| inflate(&member.bytes, size))
            .is_some_and(|read| read == body);
        json!({
            "size": body.len(),
            "padded": member.padded,
            "accepted": accepted,
            "min_member_bytes": min,
        })
    });
}

#[test]
fn gzip_limits() {
    each("gzip_limits", |name, _| match name {
        "max_batch_bytes" => json!(MAX_BATCH_BYTES),
        "max_ratio" => json!(gzip_member::MAX_RATIO),
        name => panic!("unknown limit {name}"),
    });
}

#[test]
fn settings() {
    each("settings", |name, _| match name {
        "backoff_min_ms" => json!(backoff::FIRST.as_millis()),
        "backoff_max_ms" => json!(backoff::MAX.as_millis()),
        "backoff_healthy_after_ms" => json!(backoff::HEALTHY.as_millis()),
        "backoff_jitter" => json!(backoff::JITTER),
        "keepalive_time_ms" => json!(dial::KEEPALIVE.as_millis()),
        "keepalive_timeout_ms" => json!(dial::KEEPALIVE_TIMEOUT.as_millis()),
        "max_control_plane_endpoints" => json!(MAX_ENDPOINTS),
        name => panic!("unknown setting {name}"),
    });
}

#[test]
fn limits() {
    for case in load::<Vec<Value>>("limits") {
        let name = case["name"].as_str().expect("name");
        let actual = match name {
            "retention" => json!({
                "max_batches": LIMITS.max_batches,
                "max_bytes": LIMITS.max_bytes,
                "ttl_ms": LIMITS.ttl.as_millis(),
            }),
            "batches" => json!({
                "entries_per_kind": send::BATCH_LIMIT,
                "final_flush_ms": send::FINAL_FLUSH.as_millis(),
                "interval_ms": send::BATCH_INTERVAL.as_millis(),
                "per_tick": send::BATCHES_PER_TICK,
            }),
            "cadence" => json!({
                "idle_ms": demand::SNAPSHOTS_IDLE.as_millis(),
                "live_max_ms": demand::WINDOW_MAX.as_millis(),
                "live_ms": demand::SLOW_LIVE.as_millis(),
                "metrics_live_ms": demand::METRICS_LIVE.as_millis(),
                "rule_stats_full_ms": FULL_EVERY.as_millis(),
                "status_idle_ms": demand::STATUS_IDLE.as_millis(),
            }),
            // The cap of rule hits in a report belongs to the trace pipeline, which makes the report.
            "forward filter" => continue,
            _ => panic!("unknown limit {name}"),
        };
        assert_matches(name, &case["expected"], &actual);
    }
}

fn waits(lived: &Value) -> Vec<u128> {
    let mut backoff = backoff::Backoff::default();
    let lived = lived.as_array().expect("lived");
    lived
        .iter()
        .map(|lived| backoff.wait(ms(lived.as_u64().expect("ms"))).as_millis())
        .collect()
}

#[test]
fn backoff_waits() {
    for case in load::<Vec<Value>>("backoff") {
        assert_eq!(
            case["expected_wait_ms"],
            json!(waits(&case["stream_lived_ms"])),
            "{}",
            case["name"]
        );
    }
}

#[test]
fn reconnect_waits() {
    each("reconnect_backoff", |_, case| {
        let lived = &case["input"]["lived_ms"];
        if lived.is_null() {
            let wait = ms(case["input"]["wait_ms"].as_u64().expect("wait_ms"));
            let spread: Vec<f64> = (0..2000)
                .map(|_| backoff::jitter(wait).as_secs_f64() / wait.as_secs_f64())
                .collect();
            let (low, high) = (1.0 - backoff::JITTER, 1.0 + backoff::JITTER);
            assert!(spread.iter().all(|factor| (low..high).contains(factor)));
            // The factors are spread over the range, not stuck at one value.
            assert!(spread.iter().any(|factor| *factor < 0.9));
            assert!(spread.iter().any(|factor| *factor > 1.1));
            assert_eq!(backoff::jitter(Duration::ZERO), Duration::ZERO);
            return json!({"low_factor": low, "high_factor": high});
        }
        json!({ "wait_ms": waits(lived) })
    });
}

#[test]
fn batch_due() {
    #[derive(Deserialize)]
    struct Tick {
        since_last_ms: u64,
        backlog: bool,
        urgent: bool,
        full: bool,
    }
    let last = Instant::now();
    each("batch_due", |_, case| {
        let tick: Tick = input(case);
        let now = last + ms(tick.since_last_ms);
        json!(send::batch_due(
            now,
            Some(last),
            tick.backlog,
            tick.urgent,
            tick.full
        ))
    });
    assert!(send::batch_due(last, None, false, false, false));
}

#[test]
fn telemetry_demand() {
    #[derive(Deserialize)]
    struct Step {
        at_ms: u64,
        op: String,
        #[serde(default)]
        payload: String,
    }
    let start = Instant::now();
    each("telemetry_demand", |_, case| {
        let mut demand = Demand::default();
        let mut metrics_sent = None;
        let steps: Vec<Step> = input(case);
        let states = steps.into_iter().map(|step| {
            let now = start + ms(step.at_ms);
            let mut kick = false;
            match step.op.as_str() {
                "command" => kick = demand.command(step.payload.as_bytes(), now),
                "snapshots_sent" => demand.note_snapshots_sent(now),
                "slow_sent" => demand.note_slow_sent(now),
                "metrics_sent" => metrics_sent = Some(now),
                "config_applied" => kick = demand.kick_after_apply(),
                "check" => {}
                op => panic!("unknown op {op}"),
            }
            json!({
                "kick": kick,
                "snapshots_due": demand.snapshots_due(now),
                "slow_due": demand.slow_due(now),
                "metrics_interval_ms": demand.metrics_interval(now).as_millis(),
                "metrics_due": demand.metrics_due(now, metrics_sent),
                "gzip": demand.gzip(),
            })
        });
        states.collect()
    });
}

#[derive(Deserialize)]
struct Op {
    op: String,
    #[serde(default)]
    at_ms: u64,
    #[serde(default)]
    id: String,
    #[serde(default)]
    bytes: usize,
    #[serde(default)]
    events: usize,
    #[serde(default)]
    trace_by_class: [u64; 3],
    #[serde(default)]
    process_accepted: bool,
}

/// Does one step of a retention case and returns what it answered.
fn apply(retention: &mut Retention, op: Op, start: Instant) -> Map<String, Value> {
    let now = start + ms(op.at_ms);
    let mut counts = BatchCounts {
        events: op.events,
        ..BatchCounts::default()
    };
    let [significant, watched, noise] = op.trace_by_class;
    counts.trace.significant = significant;
    counts.trace.watched = watched;
    counts.trace.noise = noise;
    let answer = match op.op.as_str() {
        "add" => {
            let body = "x".repeat(op.bytes);
            let added = retention.add(op.id.into(), body.into(), counts, now);
            Some(("added", added.into()))
        }
        "next" => {
            let sent = retention.next_due(now).map(|(id, _)| id.to_string());
            Some(("sent", sent.unwrap_or_default().into()))
        }
        "has_capacity" => Some(("has_capacity", retention.has_capacity().into())),
        "receipt" => {
            retention.receipt(&op.id, op.process_accepted);
            None
        }
        "discard" => {
            retention.discard(counts);
            None
        }
        other => panic!("unknown op {other}"),
    };
    answer
        .into_iter()
        .map(|(key, value): (&str, Value)| (key.to_owned(), value))
        .collect()
}

#[test]
fn retention() {
    #[derive(Deserialize)]
    struct Run {
        max_batches: usize,
        max_bytes: usize,
        ttl_ms: u64,
        ops: Vec<Op>,
    }
    let start = Instant::now();
    each("retention", |_, case| {
        let run: Run = input(case);
        let mut retention = Retention::new(Limits {
            max_batches: run.max_batches,
            max_bytes: run.max_bytes,
            ttl: ms(run.ttl_ms),
        });
        let mut lost = [0; 3];
        let states = run.ops.into_iter().map(|op| {
            let mut state = apply(&mut retention, op, start);
            if let Some(gone) = retention.take_lost() {
                lost[0] += gone.trace.significant;
                lost[1] += gone.trace.watched;
                lost[2] += gone.trace.noise;
            }
            let mut delivery = serde_json::to_value(retention.stats()).expect("stats");
            // Compression is a property of the stream, not of the queue.
            delivery
                .as_object_mut()
                .expect("object")
                .remove("compression");
            state.insert("delivery".into(), delivery);
            state.insert("trace_lost".into(), json!(lost));
            Value::Object(state)
        });
        states.collect()
    });
}

/// A batch collected while there was room must not be refused for its size: its events left their queues.
#[test]
fn a_batch_larger_than_the_reserve_is_kept_while_there_was_capacity() {
    let now = Instant::now();
    let mut retention = Retention::default();
    let almost = "x".repeat(LIMITS.max_bytes - (1 << 20) - 1);
    assert!(retention.add("a".into(), almost.into(), BatchCounts::default(), now));
    assert!(retention.has_capacity());
    let large = "x".repeat(2 << 20);
    assert!(retention.add(
        "b".into(),
        large.clone().into(),
        BatchCounts::default(),
        now
    ));
    assert!(!retention.has_capacity());
    assert!(!retention.add("c".into(), large.into(), BatchCounts::default(), now));
}

fn lists(snapshot: &Value) -> RuleLists {
    let names = [
        "blocklist",
        "allowlist",
        "port_policies",
        "egress_blocklist",
        "trace_policies",
    ];
    names
        .into_iter()
        .filter_map(|name| {
            let list = snapshot.get(name)?;
            let raw = RawValue::from_string(list.to_string()).expect("list");
            Some((name, raw))
        })
        .collect()
}

#[test]
fn rule_stats() {
    let start = Instant::now();
    each("rule_stats", |_, case| {
        let mut delta = RuleStatsDelta::default();
        let reports = case["input"].as_array().expect("steps").iter().map(|step| {
            let now = start + Duration::from_secs(step["after_sec"].as_u64().expect("after"));
            let snapshot = step.get("snapshot").filter(|snapshot| !snapshot.is_null());
            let report: Option<BTreeMap<_, _>> =
                snapshot.and_then(|snapshot| delta.changed(lists(snapshot), now));
            serde_json::to_value(report).expect("report")
        });
        reports.collect()
    });
}

#[tokio::test]
async fn endpoints() {
    for case in load::<Vec<Value>>("endpoints") {
        let name = case["name"].as_str().expect("name");
        let address = case["address"].as_str().expect("address");
        let Some(server) = Server::parse(address) else {
            let refused = json!({"split_error": true, "error": true});
            assert_matches(name, &case["expected"], &refused);
            continue;
        };
        let endpoints = match server.literal() {
            Some(_) => server.resolve().await.unwrap_or_default(),
            None => {
                let answers = case["resolves_to"].as_array().into_iter().flatten();
                server.endpoints(
                    answers
                        .map(|ip| ip.as_str().expect("ip").parse::<IpAddr>().expect("ip"))
                        .collect(),
                )
            }
        };
        let mut actual = json!({
            "host": server.host,
            "port": server.port,
            "split_error": false,
            "error": endpoints.is_empty(),
        });
        if !endpoints.is_empty() {
            actual["endpoints"] = json!(endpoints);
        }
        assert_matches(name, &case["expected"], &actual);
    }
}

/// 499 of a kind is not a full drain; what the filter kept back counts toward one.
#[test]
fn full_batches() {
    let of = |events: usize, filtered: usize| FastBatch {
        trace_events: (0..events).map(|_| record(event("sh"))).collect(),
        trace_filtered: filtered,
        ..FastBatch::default()
    };
    assert!(!of(499, 0).is_full(send::BATCH_LIMIT));
    assert!(of(500, 0).is_full(send::BATCH_LIMIT));
    assert!(of(499, 1).is_full(send::BATCH_LIMIT));
    let entry = json!({
        "action": "alert",
        "mode": "userspace",
        "event": {"timestamp_ns": 1, "activity_outcome": "attempt", "category": "process", "severity": 2},
    });
    let enforced = FastBatch {
        enforcement: vec![enforcement(&entry); 500],
        ..FastBatch::default()
    };
    assert!(enforced.is_full(send::BATCH_LIMIT));
}

#[test]
fn a_split_batch_loses_and_repeats_nothing() {
    let of = |events: usize| FastBatch {
        trace_events: (0..events).map(|_| record(event("sh"))).collect(),
        forward: Some(ForwardReport {
            digest: "d".into(),
            rule_hits: BTreeMap::from([("rule".into(), 1)]),
        }),
        ..FastBatch::default()
    };
    assert!(of(1).split().is_none());
    for events in [2, 3, 500] {
        let mut first = of(events);
        let rest = first.split().expect("two or more events");
        assert_eq!(first.trace_events.len(), events / 2);
        assert_eq!(first.counts().events + rest.counts().events, events);
        let rest = rest.forward.expect("the digest is on every batch");
        assert_eq!((rest.digest.as_str(), rest.rule_hits.len()), ("d", 0));
    }
}

#[tokio::test]
async fn the_binary_can_resolve_the_control_plane() {
    let literal = "[::1]:9090".parse().expect("address");
    assert_eq!(
        crate::control_plane_endpoints("dns:///[::1]:9090").await,
        [literal]
    );
    assert!(crate::control_plane_endpoints("no-port").await.is_empty());
}

#[test]
fn server_names() {
    let server = Server::parse("[fe80::1%eth0]:9090").expect("address");
    assert_eq!(server.name(), "fe80::1");
    assert_eq!(server.authority(), "[fe80::1]:9090");
    let server = Server::parse(" cp.example:443 ").expect("address");
    assert_eq!(
        (server.name(), server.authority().as_str()),
        ("cp.example", "cp.example:443")
    );
    for bad in ["cp.example:+443", "[::1:9090", "::1]:9090", "[]:1", "a/b:1"] {
        assert_eq!(Server::parse(bad), None, "{bad}");
    }
}

//! The goldens of the batches and of what opens a stream.

use std::{sync::atomic::Ordering, time::Duration};

use serde::Deserialize;
use serde_json::{Value, json, value::RawValue};
use tokio::sync::mpsc;
use wafio_host_golden::{Case, assert_matches, load};
use wafio_host_model::trace::Category;
use wafio_host_proto::agent::v1::{AgentMessage, BundleUpdate, agent_message::Kind};

use super::{
    fakes::{Report, Sink, ack, agent, body, channel, event, lock, parts, record as record_of},
    model::{enforcement, firewall_event, metrics, record, typed},
    units::each,
};
use crate::{
    FastBatch, HostInfo,
    stream::{Agent, Session},
    wire::Payload,
};

fn fast_batch(input: &Value) -> FastBatch {
    let list = |key: &str| input[key].as_array().cloned().unwrap_or_default();
    FastBatch {
        trace_events: list("trace_events").iter().map(record).collect(),
        firewall_events: list("firewall_events").iter().map(firewall_event).collect(),
        enforcement: list("enforcement").iter().map(enforcement).collect(),
        metrics: input.get("metrics").map(metrics),
        forward: None,
        trace_filtered: 0,
    }
}

pub(super) async fn bundle(session: &Session<'_>, command_id: &str, body: &str) {
    let update = BundleUpdate {
        command_id: command_id.into(),
        bundle_json: body.into(),
        ..BundleUpdate::default()
    };
    session
        .handle(crate::tests::downstream::server_bundle(update))
        .await
        .expect("the stream stays");
}

/// Sends the next queued batch of the source, as the last flush of a stream does.
async fn send_queued(session: &Session<'_>) {
    let mut batch = FastBatch::default();
    session
        .agent
        .source
        .fill_fast(&mut batch, usize::MAX, false);
    session.retain(Payload::fast(&batch), batch.counts());
    session.flush().await;
}

fn sent(message: AgentMessage) -> Value {
    let ack = ack(message);
    json!({
        "command_id": ack.command_id,
        "ok": ack.ok,
        "gzip_in_payload": !ack.payload.is_empty(),
        "payload": body(&ack),
    })
}

/// The forwarding filter of each case as the control plane wrote it: its digest covers the exact text.
fn filters(file: &str) -> Vec<Option<String>> {
    #[derive(Deserialize)]
    struct Input {
        forward_filter: Option<Box<RawValue>>,
    }
    load::<Vec<Case<Input>>>(file)
        .into_iter()
        .map(|case| {
            case.input
                .forward_filter
                .map(|filter| compact(filter.get()))
        })
        .collect()
}

/// Drops the indentation of the golden file and keeps the order of the keys.
fn compact(json: &str) -> String {
    let (mut string, mut escaped) = (false, false);
    let keep = |c: &char| {
        let inside = string;
        if escaped {
            escaped = false;
        } else if *c == '\\' {
            escaped = true;
        } else if *c == '"' {
            string = !string;
        }
        inside || !c.is_ascii_whitespace()
    };
    json.chars().filter(keep).collect()
}

async fn open<'a>(
    agent: &'a Agent,
    input: &Value,
    filter: Option<&str>,
) -> (Session<'a>, mpsc::Receiver<AgentMessage>) {
    let (tx, rx) = channel();
    let session = Session::new(agent, tx);
    if input["gzip"] == true {
        bundle(&session, "telemetry:demand", r#"{"telemetry_gzip":true}"#).await;
    }
    if let Some(filter) = filter {
        bundle(&session, "trace:forward_filter", filter).await;
    }
    (session, rx)
}

#[tokio::test(start_paused = true)]
async fn telemetry_payloads() {
    let cases = load::<Vec<Value>>("telemetry_payloads");
    for (case, filter) in cases.into_iter().zip(filters("telemetry_payloads")) {
        let filter = filter.as_deref();
        let name = case["name"].as_str().expect("name");
        let mut input = case["input"].clone();
        let mut expected = case["expected"].clone();
        typed(&mut input);
        typed(&mut expected);
        let (source, sink) = parts();
        let agent = agent(&source, &sink, Report::default());
        let (mut session, mut rx) = open(&agent, &input, filter).await;
        let mut messages = Vec::new();
        let mut failed = None;
        let batches = input["batches"].as_array().expect("batches");
        for (at, batch) in batches.iter().enumerate() {
            source.queue(fast_batch(batch));
            if batch["send_fails"] == true {
                // The stream is gone, and the next one takes over.
                rx.close();
                send_queued(&session).await;
                (session, rx) = open(&agent, &input, filter).await;
                failed = Some(at);
                continue;
            }
            send_queued(&session).await;
            messages.push(sent(rx.try_recv().expect("a batch was sent")));
        }
        // The batch that failed goes again, unchanged.
        if let Some(at) = failed {
            tokio::time::advance(Duration::from_secs(2)).await;
            session.flush().await;
            messages.insert(at, sent(rx.try_recv().expect("sent again")));
        }
        let actual = json!({
            "sent": messages,
            "forward_filtered_suppressed": source.suppressed.load(Ordering::Relaxed),
            "forward_filtered_unstored": source.unstored.load(Ordering::Relaxed),
        });
        assert_matches(name, &expected, &actual);
    }
}

#[tokio::test]
async fn telemetry_slow() {
    let cases = load::<Vec<Value>>("telemetry_slow");
    for (case, filter) in cases.into_iter().zip(filters("telemetry_slow")) {
        let name = case["name"].as_str().expect("name");
        let mut input = case["input"].clone();
        let (source, sink) = parts();
        let agent = agent(&source, &sink, Report::default());
        let (session, mut rx) = open(&agent, &input, filter.as_deref()).await;
        as_the_agent_collects(&mut input, &sink);
        *lock(&source.slow) = input;
        session.send_slow(&mut Default::default()).await;
        let actual = sent(rx.try_recv().expect("a batch was sent"));
        assert_matches(name, &case["expected"], &actual);
    }
}

/// What the collectors do before the stream sees the parts: the trace status
/// names the filter in force, and each rule list is ordered by its key.
fn as_the_agent_collects(input: &mut Value, sink: &Sink) {
    let filter = lock(&sink.filter).clone();
    if let Some(status) = input["trace_status"].as_object_mut() {
        status.insert("forward_filter".into(), json!(filter.state()));
        status.remove("forward_filter_digest");
        if !filter.digest().is_empty() {
            status.insert("forward_filter_digest".into(), filter.digest().into());
        }
        status.insert("forward_filtered_suppressed".into(), 0.into());
        status.insert("forward_filtered_unstored".into(), 0.into());
    }
    if let Some(lists) = input["rule_stats"].as_object_mut() {
        for list in lists.values_mut().filter_map(Value::as_array_mut) {
            list.sort_by_key(|entry| entry["ip"].as_str().map(str::to_owned));
        }
    }
}

#[tokio::test]
async fn telemetry_gzip() {
    for case in load::<Vec<Value>>("telemetry_gzip") {
        let name = case["name"].as_str().expect("name");
        let copies = case["input"]["copies"].as_u64().expect("copies") as usize;
        let args = case["input"]["args_bytes"].as_u64().expect("args") as usize;
        let mut event = event("sh");
        event.category = Category::PROCESS;
        event.args = "a".repeat(args).into();
        let (source, sink) = parts();
        let agent = agent(&source, &sink, Report::default());
        let (session, mut rx) = open(&agent, &json!({"gzip": true}), None).await;
        source.queue(FastBatch {
            trace_events: (0..copies).map(|_| record_of(event.clone())).collect(),
            ..FastBatch::default()
        });
        send_queued(&session).await;
        let batch = ack(rx.try_recv().expect("a batch was sent"));
        let actual = json!({
            "events": body(&batch)["trace_events"].as_array().map_or(0, Vec::len),
            "padded_batches_after": agent.link.delivery().padded_batches,
        });
        assert_matches(name, &case["expected"], &actual);
    }
}

#[tokio::test]
async fn handshake() {
    for case in load::<Vec<Value>>("handshake") {
        let name = case["name"].as_str().expect("name");
        let input = &case["input"];
        let text = |key: &str| input[key].as_str().expect("text").to_owned();
        let (source, sink) = parts();
        if !input["policy_source"].is_null() {
            *lock(&sink.policy) = input["policy_source"].to_string().into_bytes();
        }
        let mut agent = agent(&source, &sink, Report::default());
        agent.settings.agent_name = text("agent_name");
        agent.settings.hostname = text("hostname");
        agent.settings.host_key = text("host_key");
        agent.settings.version = text("agent_version").leak();
        let (tx, mut rx) = channel();
        Session::new(&agent, tx).handshake().await.expect("sent");
        let Some(Kind::Hello(hello)) = rx.try_recv().expect("a hello").kind else {
            panic!("{name}: the hello goes first");
        };
        assert!(!format!("{hello:?}").contains(&hello.host_key), "{name}");
        let source = ack(rx.try_recv().expect("the policy source"));
        let mut expected = case["expected"].clone();
        // The source is JSON inside a string; the key order is not part of it.
        let parsed = |text: &str| serde_json::from_str::<Value>(text).expect("JSON");
        expected["ack"]["error"] = parsed(expected["ack"]["error"].as_str().expect("error"));
        let actual = json!({
            "hello": {
                "agent_name": hello.agent_name,
                "agent_version": hello.agent_version,
                "hostname": hello.hostname,
                "host_key": hello.host_key,
                "features": hello.features,
            },
            "ack": {"command_id": source.command_id, "ok": source.ok, "error": parsed(&source.error)},
        });
        assert_matches(name, &expected, &actual);
    }
}

#[tokio::test]
async fn an_agent_without_a_name_takes_the_host_name() {
    let (source, sink) = parts();
    let mut agent = agent(&source, &sink, Report::default());
    agent.settings.agent_name.clear();
    let (tx, mut rx) = channel();
    Session::new(&agent, tx).handshake().await.expect("sent");
    let Some(Kind::Hello(hello)) = rx.try_recv().expect("a hello").kind else {
        panic!("the hello goes first");
    };
    assert_eq!(hello.agent_name, "edge-1.example@ebpf");
}

/// The files of the dataset are checked by the binary; the stream wraps what it reports.
#[tokio::test]
async fn secdata_status() {
    for case in load::<Vec<Value>>("secdata_status") {
        let name = case["name"].as_str().expect("name");
        let security_data = case["expected"]["status"].to_string().into_bytes();
        let (source, sink) = parts();
        let agent = agent(&source, &sink, Report { security_data });
        let (tx, mut rx) = channel();
        Session::new(&agent, tx)
            .handle(super::downstream::welcome())
            .await
            .expect("the stream stays");
        let sent = ack(rx.try_recv().expect("the status"));
        let actual = json!({
            "command_id": sent.command_id,
            "ok": sent.ok,
            "status": serde_json::from_str::<Value>(&sent.error).expect("JSON"),
        });
        assert_matches(name, &case["expected"], &actual);
    }
}

#[test]
fn host_info() {
    each("host_info", |name, case| {
        if name == "heartbeat identity" {
            let info = HostInfo::collect("dev");
            assert!(info.boot_time > 0 && info.memory_total_bytes > 0 && info.cpu_count > 0);
            assert!(!info.hostname.is_empty() && !info.kernel_release.is_empty());
            return json!({
                "agent_kind": info.agent_kind,
                "agent_version": info.agent_version,
                "unix_time_set": super::stream::unix_time_is_set(),
            });
        }
        serde_json::to_value(host_facts(&case["input"])).expect("host info")
    });
}

/// The host facts a golden case names; the others stay empty.
fn host_facts(input: &Value) -> HostInfo {
    let text = |key: &str| String::from(input[key].as_str().unwrap_or_default());
    let number = |key: &str| input[key].as_u64().unwrap_or(0);
    let float = |key: &str| input[key].as_f64().unwrap_or(0.0);
    let leak = |key: &str| -> &'static str { text(key).leak() };
    let features = input["firewall_features"].as_array().into_iter().flatten();
    HostInfo {
        hostname: text("hostname"),
        os: leak("os"),
        os_version: text("os_version"),
        kernel_name: text("kernel_name"),
        kernel_release: text("kernel_release"),
        arch: leak("arch"),
        cpu_count: number("cpu_count") as usize,
        cpu_model: text("cpu_model"),
        cpu_mhz: float("cpu_mhz"),
        memory_total_bytes: number("memory_total_bytes"),
        memory_used_bytes: number("memory_used_bytes"),
        memory_free_bytes: number("memory_free_bytes"),
        load_avg_1: float("load_avg_1"),
        load_avg_5: float("load_avg_5"),
        load_avg_15: float("load_avg_15"),
        uptime_seconds: number("uptime_seconds") as i64,
        boot_time: number("boot_time") as i64,
        agent_version: text("agent_version"),
        agent_kind: leak("agent_kind"),
        distro: text("distro"),
        distro_like: text("distro_like"),
        virt_type: text("virt_type"),
        public_ip: text("public_ip"),
        timezone: text("timezone"),
        disk_total_bytes: number("disk_total_bytes"),
        disk_free_bytes: number("disk_free_bytes"),
        primary_ip: text("primary_ip"),
        primary_interface: text("primary_interface"),
        selinux_mode: text("selinux_mode"),
        apparmor: text("apparmor"),
        bpf_lsm: text("bpf_lsm"),
        container_runtime: text("container_runtime"),
        binary_path: text("binary_path"),
        install_dir: text("install_dir"),
        service_name: text("service_name"),
        service_user: text("service_user"),
        ssh_ports: serde_json::from_value(input["ssh_ports"].clone()).unwrap_or_default(),
        firewall_features: features
            .map(|feature| -> &'static str { feature.as_str().expect("feature").to_owned().leak() })
            .collect(),
    }
}

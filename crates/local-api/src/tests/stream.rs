//! What one stream is sent, tick by tick.

use std::{collections::BTreeSet, sync::Arc, time::Duration};

use http_body_util::Either;
use hyper::Method;
use serde_json::{Value, json};
use wafio_host_protect::Background;

use super::{
    fakes::{FakeFirewall, FakeTrace, Mode, blocklist_drop, enforcer, openat},
    support::{Log, Server, api, parse_frame},
};
use crate::{
    request::Query,
    response::Frames,
    router::Api,
    sse::{self, Channel, Cursor, Stream, parse_channels},
};

type Host = Arc<Api<FakeFirewall, FakeTrace>>;

fn host(ring: usize) -> Host {
    let firewall = FakeFirewall::over(Mode::Live, wafio_host_bpf::fake::firewall_maps(), ring);
    Arc::new(api(Some(firewall), Some(FakeTrace::with_ring(ring)), None))
}

fn fill(host: &Host, events: usize) {
    for _ in 0..events {
        host.firewall
            .as_ref()
            .expect("a firewall")
            .push(blocklist_drop());
        host.trace.as_ref().expect("a tracer").push(openat());
    }
}

fn frames(batch: &[u8]) -> Vec<Value> {
    let text = std::str::from_utf8(batch).expect("UTF-8");
    let frames = text.split_inclusive("\n\n");
    frames.map(parse_frame).collect()
}

/// The data of the frames of `channel`.
fn sent(batch: &[u8], channel: &str) -> Option<Value> {
    let mut frames = frames(batch).into_iter();
    let found = frames.find(|frame| frame["event"] == channel);
    found.map(|mut frame| frame["data"].take())
}

fn event_channels() -> BTreeSet<Channel> {
    parse_channels("events,trace")
}

#[test]
fn a_stream_starts_at_the_end_of_both_rings() {
    let host = host(100);
    fill(&host, 3);
    let (mut first, burst) = Stream::open(host.clone(), event_channels());
    let (mut second, _) = Stream::open(host.clone(), event_channels());
    assert!(burst.is_empty());
    assert_eq!(frames(&first.tick()), [json!({ "comment": "hb 1" })]);

    fill(&host, 2);
    for stream in [&mut first, &mut second] {
        let batch = stream.tick();
        assert_eq!(sent(&batch, "events").expect("events")["count"], 2);
        let trace = sent(&batch, "trace").expect("trace");
        assert_eq!(trace.as_array().expect("events").len(), 2);
    }
}

#[test]
fn a_frame_takes_a_bounded_batch() {
    let host = host(5000);
    let (mut stream, _) = Stream::open(host.clone(), event_channels());
    fill(&host, 700);
    let mut sizes = Vec::new();
    for _ in 0..4 {
        let batch = stream.tick();
        let events = sent(&batch, "events").map_or(json!(0), |data| data["count"].clone());
        let trace = sent(&batch, "trace");
        let trace = trace.map_or(0, |data| data.as_array().expect("events").len());
        sizes.push((events, trace));
    }
    let expected = [(200, 500), (200, 200), (200, 0), (100, 0)];
    assert_eq!(
        sizes,
        expected.map(|(events, trace)| (json!(events), trace))
    );
}

#[test]
fn a_client_that_falls_behind_is_logged_once() {
    let log = Log::capture();
    let host = host(16);
    let (mut stream, _) = Stream::open(host.clone(), event_channels());
    fill(&host, 40);
    stream.tick();
    fill(&host, 40);
    stream.tick();
    drop(stream);

    let lines = log.lines("[ebpf]");
    assert_eq!(lines.len(), 3, "{lines:?}");
    assert!(lines[0].ends_with(
        "[ebpf] stream client fell behind: the firewall event ring overwrote 24 events before it read them"
    ), "{lines:?}");
    assert!(
        lines[1].contains("the trace event ring overwrote 24 events"),
        "{lines:?}"
    );
    assert!(lines[2].ends_with(
        "[ebpf] stream client fell behind: 48 firewall and 48 trace events were overwritten before it read them"
    ), "{lines:?}");
}

#[test]
fn a_cursor_without_loss_says_nothing() {
    let log = Log::capture();
    let mut cursor = Cursor::at(4);
    cursor.advance("trace event", 9, 0);
    assert_eq!((cursor.position, cursor.skipped), (9, 0));
    assert!(log.lines("").is_empty());
}

/// Events at every tick must not push the slower channels out.
#[tokio::test]
async fn the_slow_channels_keep_their_pace_under_a_flood() {
    let (enforcer, _protect): (_, Background) = enforcer();
    let firewall = FakeFirewall::new(Mode::Live);
    let host = Arc::new(api(
        Some(firewall),
        Some(FakeTrace::with_ring(100)),
        Some(enforcer),
    ));
    let channels = parse_channels("metrics,events,connections,bandwidth,stats,status,enforcement");
    let (mut stream, burst) = Stream::open(host.clone(), channels);
    let names = |batch: &[u8]| -> Vec<String> {
        let frames = frames(batch).into_iter();
        let names = frames.filter_map(|frame| frame["event"].as_str().map(str::to_owned));
        names.collect()
    };
    assert_eq!(
        names(&burst),
        [
            "status",
            "metrics",
            "connections",
            "bandwidth",
            "stats",
            "enforcement"
        ]
    );
    for tick in 1..=15 {
        host.firewall
            .as_ref()
            .expect("a firewall")
            .push(blocklist_drop());
        let names = names(&stream.tick());
        let has = |name: &str| names.iter().any(|sent| sent == name);
        assert!(
            has("metrics") && has("events") && has("enforcement"),
            "{tick}"
        );
        for slow in ["connections", "bandwidth", "stats"] {
            assert_eq!(has(slow), tick % 3 == 0, "{slow} at tick {tick}");
        }
        assert_eq!(has("status"), tick % 5 == 0, "status at tick {tick}");
    }
}

#[tokio::test]
async fn trace_events_are_read_without_being_taken() {
    let server = Server::start(api(None::<FakeFirewall>, Some(FakeTrace::new()), None)).await;
    let path = "/api/ebpf/trace/events?limit=2";
    for _ in 0..2 {
        let events = server.get(path).await.json();
        let pids: Vec<&Value> = events
            .as_array()
            .expect("events")
            .iter()
            .map(|event| &event["pid"])
            .collect();
        assert_eq!(pids, [103, 104]);
    }
}

#[tokio::test]
async fn a_policy_id_is_never_wrapped() {
    let (enforcer, _protect) = enforcer();
    let api = api(None::<FakeFirewall>, Some(FakeTrace::new()), Some(enforcer));
    let server = Server::start(api).await;
    for (id, status) in [
        ("1", 200),
        ("12", 404),
        ("4294967295", 404),
        ("4294967297", 400),
        ("-4", 400),
        ("0", 400),
        ("1/x", 400),
        ("", 400),
    ] {
        let reply = server.get(&format!("/api/ebpf/trace/policies/{id}")).await;
        assert_eq!(reply.status, status, "{id:?}: {}", reply.text());
    }
}

/// A client that does not read costs one waiting batch, whatever arrives meanwhile.
#[tokio::test(start_paused = true)]
async fn one_batch_waits_for_a_client_that_does_not_read() {
    let host = host(100);
    let response = sse::respond(host.clone(), &Method::GET, Query("channels=trace"));
    let Either::Right(Frames(waiting)) = response.into_body() else {
        panic!("a stream");
    };
    for _ in 0..8 {
        fill(&host, 1);
        tokio::time::sleep(Duration::from_millis(1100)).await;
    }
    assert_eq!(waiting.len(), 1);
}

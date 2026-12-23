//! The life of the stream over a control plane played by the test, in paused time.

use std::{
    collections::HashMap,
    sync::{Arc, atomic::Ordering},
    thread,
    time::Duration,
};

use serde_json::{Value, json};
use tokio::{
    sync::mpsc,
    task::JoinHandle,
    time::{Instant, timeout},
};
use tokio_stream::wrappers::UnboundedReceiverStream;
use tokio_util::sync::CancellationToken;
use tonic::Status;
use wafio_host_proto::agent::v1::{AgentMessage, ServerMessage, agent_message::Kind};
use wafio_host_trace_rules::FilterState;

use super::{
    downstream::{command, welcome},
    fakes::{Report, Sink, Source, agent, body, channel, event, lock, parts, record},
};
use crate::{
    Compression, FastBatch, Link,
    dial::QUEUE,
    retention::LIMITS,
    send::{FINAL_FLUSH, MAX_BODY_BYTES},
    stream::{Connection, Dial, Inbound, Session, serve},
};

/// Whether a heartbeat carries the time.
pub(super) fn unix_time_is_set() -> bool {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("runtime");
    let (source, sink) = parts();
    let agent = agent(&source, &sink, Report::default());
    let (tx, mut rx) = channel();
    runtime.block_on(Session::new(&agent, tx).heartbeat(Vec::new()));
    matches!(
        rx.try_recv().expect("sent").kind,
        Some(Kind::Heartbeat(heartbeat)) if heartbeat.unix_time > 0
    )
}

/// The control plane's side of one stream.
struct Peer {
    sent: mpsc::Receiver<AgentMessage>,
    messages: mpsc::UnboundedSender<Result<ServerMessage, Status>>,
}

impl Peer {
    fn send(&self, message: ServerMessage) {
        self.messages.send(Ok(message)).expect("the agent listens");
    }

    async fn message(&mut self) -> Kind {
        let message = self.sent.recv().await.expect("the stream is open");
        message.kind.expect("a kind")
    }

    /// The next telemetry batch that carries `key`.
    async fn batch_with(&mut self, key: &str) -> Value {
        loop {
            if let Kind::Ack(ack) = self.message().await
                && ack.command_id == "ebpf:telemetry:v2"
            {
                let batch = body(&ack);
                if !batch[key].is_null() {
                    return batch;
                }
            }
        }
    }

    /// A receipt for a stream that is already gone is dropped.
    fn confirm(&self, batch: &Value) {
        let receipt = serde_json::json!({
            "batch_id": batch["batch_id"],
            "process_accepted": true,
        });
        let receipt = command("ebpf:telemetry:receipt", &receipt.to_string());
        let _ = self.messages.send(Ok(receipt));
    }
}

#[derive(Clone, Copy)]
enum Answer {
    Refused,
    /// The dial never returns.
    Hanging,
    /// The stream opens and the control plane says nothing.
    Silent,
    Open,
}

struct FakeDialer {
    /// The next answers; `Open` once they are used up.
    answers: Vec<Answer>,
    dials: mpsc::UnboundedSender<Instant>,
    peers: mpsc::UnboundedSender<Peer>,
}

impl Dial for FakeDialer {
    async fn dial(&mut self) -> Result<Connection, String> {
        self.dials.send(Instant::now()).expect("the test runs");
        let answer = if self.answers.is_empty() {
            Answer::Open
        } else {
            self.answers.remove(0)
        };
        match answer {
            Answer::Refused => return Err("refused".into()),
            Answer::Hanging => std::future::pending::<()>().await,
            Answer::Silent | Answer::Open => {}
        }
        let (outbound, sent) = channel();
        let (messages, inbound) = mpsc::unbounded_channel();
        let peer = Peer { sent, messages };
        self.peers.send(peer).expect("the test runs");
        let inbound = Box::pin(async move {
            if let Answer::Silent = answer {
                std::future::pending::<()>().await;
            }
            Ok(Box::pin(UnboundedReceiverStream::new(inbound)) as Inbound)
        });
        Ok(Connection { outbound, inbound })
    }
}

struct Run {
    source: Arc<Source>,
    sink: Arc<Sink>,
    link: Link,
    stop: CancellationToken,
    dials: mpsc::UnboundedReceiver<Instant>,
    peers: mpsc::UnboundedReceiver<Peer>,
    task: JoinHandle<()>,
}

impl Run {
    fn start(answers: Vec<Answer>) -> Self {
        let (source, sink) = parts();
        let agent = agent(&source, &sink, Report::default());
        let link = agent.link.clone();
        let stop = CancellationToken::new();
        let (dials_tx, dials) = mpsc::unbounded_channel();
        let (peers_tx, peers) = mpsc::unbounded_channel();
        let dialer = FakeDialer {
            answers,
            dials: dials_tx,
            peers: peers_tx,
        };
        let task = tokio::spawn(serve(dialer, agent, stop.clone()));
        Self {
            source,
            sink,
            link,
            stop,
            dials,
            peers,
            task,
        }
    }

    /// A stream the control plane has welcomed.
    async fn peer(&mut self) -> Peer {
        let peer = self.peers.recv().await.expect("a dial");
        peer.send(welcome());
        while !self.link.connected() {
            tokio::task::yield_now().await;
        }
        peer
    }

    /// Stops the agent and returns how long that took.
    async fn finish(self) -> Duration {
        let started = Instant::now();
        self.stop.cancel();
        self.task.await.expect("the stream task ends");
        started.elapsed()
    }
}

async fn sleep(seconds: u64) {
    tokio::time::sleep(Duration::from_secs(seconds)).await;
}

/// Confirms every batch and hands it on, so that the stream never waits for its reader.
fn confirming(mut peer: Peer) -> mpsc::UnboundedReceiver<Value> {
    let (batches, received) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Some(message) = peer.sent.recv().await {
            if let Some(Kind::Ack(ack)) = message.kind
                && ack.command_id == "ebpf:telemetry:v2"
            {
                let batch = body(&ack);
                peer.confirm(&batch);
                let _ = batches.send(batch);
            }
        }
    });
    received
}

async fn next_with(batches: &mut mpsc::UnboundedReceiver<Value>, key: &str) -> Value {
    loop {
        let batch = batches.recv().await.expect("the stream is open");
        if !batch[key].is_null() {
            return batch;
        }
    }
}

fn events_in(batch: &Value) -> usize {
    batch["trace_events"].as_array().map_or(0, Vec::len)
}

/// Sends a filter the agent refuses, which is still another one than none.
async fn give_filter(peer: &Peer, sink: &Sink) {
    let given = lock(&sink.filters).len();
    peer.send(command("trace:forward_filter", "{}"));
    while lock(&sink.filters).len() == given {
        tokio::task::yield_now().await;
    }
}

#[tokio::test(start_paused = true)]
async fn dials_again_with_growing_waits_that_start_over_after_a_healthy_stream() {
    let mut run = Run::start(vec![Answer::Refused; 4]);
    let mut last = run.dials.recv().await.expect("dial");
    for seconds in [1.0, 2.0, 4.0, 8.0] {
        let next = run.dials.recv().await.expect("dial");
        let waited = (next - last).as_secs_f64();
        assert!(
            (seconds * 0.8..=seconds * 1.2 + 0.01).contains(&waited),
            "waited {waited} for {seconds}"
        );
        last = next;
    }
    let peer = run.peer().await;
    sleep(61).await;
    let closed = Instant::now();
    drop(peer.messages);
    let waited = (run.dials.recv().await.expect("dial") - closed).as_secs_f64();
    assert!((0.8..=1.21).contains(&waited), "waited {waited}");
    run.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_batch_without_a_receipt_goes_again_on_the_next_stream() {
    let mut run = Run::start(Vec::new());
    let mut first = run.peer().await;
    run.source.queue_events(3);
    let batch = first.batch_with("trace_events").await;
    drop(first);
    let mut second = run.peer().await;
    let again = second.batch_with("trace_events").await;
    assert_eq!(again, batch);
    second.confirm(&again);
    sleep(1).await;
    assert!(run.link.delivery().resent_batches >= 1);
    assert_eq!(run.link.delivery().dropped_batches, 0);
    let source = run.source.clone();
    run.finish().await;
    assert!(lock(&source.lost).is_empty());
}

#[tokio::test(start_paused = true)]
async fn stop_sends_the_last_batch_and_waits_for_its_receipt() {
    let mut run = Run::start(Vec::new());
    let mut peer = run.peer().await;
    sleep(1).await;
    run.source.queue_events(2);
    let (source, sink, link) = (run.source.clone(), run.sink.clone(), run.link.clone());
    let started = Instant::now();
    run.stop.cancel();
    let mut events = 0;
    // Confirms everything until the agent closes the stream.
    while let Some(message) = peer.sent.recv().await {
        if let Some(Kind::Ack(ack)) = message.kind
            && ack.command_id == "ebpf:telemetry:v2"
        {
            let batch = body(&ack);
            events += batch["trace_events"].as_array().map_or(0, Vec::len);
            peer.confirm(&batch);
        }
    }
    run.task.await.expect("the stream task ends");
    assert_eq!(events, 2);
    assert_eq!(link.delivery().pending_batches, 0);
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "{:?}",
        started.elapsed()
    );
    assert!(source.released.load(Ordering::Relaxed));
    assert_eq!(lock(&sink.filters).first(), Some(&FilterState::Off));
    assert!(!link.connected());
}

#[tokio::test(start_paused = true)]
async fn stop_gives_up_on_receipts_after_three_seconds() {
    let mut run = Run::start(Vec::new());
    let _peer = run.peer().await;
    run.source.queue_events(1);
    let link = run.link.clone();
    let took = run.finish().await;
    assert_eq!(took, Duration::from_secs(3));
    assert!(link.delivery().pending_batches > 0);
}

#[tokio::test(start_paused = true)]
async fn rule_hits_of_held_back_events_go_in_the_last_batch() {
    let mut run = Run::start(Vec::new());
    let mut peer = run.peer().await;
    sleep(1).await;
    lock(&run.source.held_hits).insert("quiet".into(), 1);
    run.stop.cancel();
    // Batches from before the stop carry the digest only.
    let batch = loop {
        let batch = peer.batch_with("trace_forward").await;
        if !batch["trace_forward"]["rule_hits"].is_null() {
            break batch;
        }
    };
    assert_eq!(batch["trace_forward"]["rule_hits"]["quiet"], 1);
    assert!(batch["trace_events"].is_null());
    run.finish().await;
}

#[tokio::test(start_paused = true)]
async fn stop_ends_at_once_without_a_stream() {
    for answers in [vec![Answer::Hanging], vec![Answer::Refused]] {
        let mut run = Run::start(answers);
        run.dials.recv().await.expect("dial");
        // Shorter than the first wait, so the refused dial is still backing off.
        tokio::time::sleep(Duration::from_millis(500)).await;
        run.source.queue_events(1);
        let source = run.source.clone();
        let took = run.finish().await;
        assert_eq!(took, Duration::ZERO);
        assert!(!source.released.load(Ordering::Relaxed));
    }
}

#[tokio::test(start_paused = true)]
async fn a_stop_flushes_to_a_control_plane_that_never_answered() {
    let mut run = Run::start(vec![Answer::Silent]);
    let mut peer = run.peers.recv().await.expect("a dial");
    tokio::time::sleep(Duration::from_millis(100)).await;
    run.source.queue_events(2);
    let started = Instant::now();
    run.stop.cancel();
    let batch = peer.batch_with("trace_events").await;
    assert_eq!(batch["trace_events"].as_array().map(Vec::len), Some(2));
    run.task.await.expect("the stream task ends");
    assert_eq!(started.elapsed(), Duration::from_secs(3));
}

#[tokio::test(start_paused = true)]
async fn events_too_long_for_one_message_go_in_several() {
    let mut run = Run::start(Vec::new());
    let mut peer = run.peer().await;
    let mut long = event("sh");
    // Each control byte is six bytes of JSON: 200 of these are about 12 MiB.
    long.args = "\u{1}".repeat(10_000).into();
    run.source.queue(FastBatch {
        trace_events: (0..200).map(|_| record(long.clone())).collect(),
        ..FastBatch::default()
    });
    let (mut events, mut batches) = (0, 0);
    while events < 200 {
        let batch = peer.batch_with("trace_events").await;
        assert!(batch.to_string().len() <= MAX_BODY_BYTES);
        events += batch["trace_events"].as_array().map_or(0, Vec::len);
        batches += 1;
        peer.confirm(&batch);
    }
    assert_eq!(events, 200);
    assert!(batches >= 3, "{batches}");
    assert_eq!(run.link.delivery().dropped_batches, 0);
    run.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_full_retention_leaves_events_in_their_queues() {
    let mut run = Run::start(Vec::new());
    let mut peer = run.peer().await;
    for _ in 0..80 {
        run.source.queue_events(500);
    }
    let reader = tokio::spawn(async move { while peer.sent.recv().await.is_some() {} });
    sleep(30).await;
    let delivery = run.link.delivery();
    let left = lock(&run.source.queued).len();
    assert_eq!(delivery.pending_batches, 64);
    assert!(left >= 16, "{left} batches left");
    assert_eq!(delivery.dropped_events, 0);
    // Unconfirmed for a minute, they are lost, and the trace hears of it.
    sleep(40).await;
    let lost: u64 = lock(&run.source.lost)
        .iter()
        .map(|counts| counts.trace.significant)
        .sum();
    assert_eq!(lost, run.link.delivery().dropped_events);
    assert!(lost >= 500 * 60, "{lost} events");
    reader.abort();
    run.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_backlog_sends_four_batches_a_tick() {
    let mut run = Run::start(Vec::new());
    let mut peer = run.peer().await;
    for _ in 0..8 {
        run.source.queue_events(500);
    }
    let started = Instant::now();
    for _ in 0..8 {
        let batch = peer.batch_with("trace_events").await;
        peer.confirm(&batch);
    }
    assert!(
        started.elapsed() <= Duration::from_millis(500),
        "{:?}",
        started.elapsed()
    );
    run.finish().await;
}

#[tokio::test(start_paused = true)]
async fn the_cadence_follows_the_demand() {
    let mut run = Run::start(Vec::new());
    let mut peer = run.peer().await;
    let messages = peer.messages.clone();
    let reader = tokio::spawn(async move { while peer.sent.recv().await.is_some() {} });
    let send = |message| messages.send(Ok(message)).expect("the agent listens");
    let slow = |source: &Source| std::mem::take(&mut *lock(&source.slow_fills));
    let metrics = |source: &Source| {
        let fills = std::mem::take(&mut *lock(&source.fills));
        fills.into_iter().filter(|metrics| *metrics).count()
    };
    // Until the control plane asks for less, everything stays live.
    sleep(10).await;
    assert_eq!(slow(&run.source), [true; 4]);
    assert!((9..=11).contains(&metrics(&run.source)));

    send(command("telemetry:demand", r#"{"status_on_demand":true}"#));
    sleep(1).await;
    metrics(&run.source);
    slow(&run.source);
    sleep(95).await;
    // A status every 30 s, the snapshots every minute, metrics with the status.
    let idle = slow(&run.source);
    assert_eq!(idle.len(), 3, "{idle:?}");
    assert!(idle.iter().filter(|snapshots| **snapshots).count() >= 1);
    assert!((2..=4).contains(&metrics(&run.source)));

    send(command("telemetry:demand", r#"{"status_live_for_sec":30}"#));
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert_eq!(
        slow(&run.source).len(),
        1,
        "a window that opens sends at once"
    );

    // An applied bundle shows without waiting for the next status.
    sleep(60).await;
    slow(&run.source);
    send(command("bundle-1", "{}"));
    while lock(&run.sink.applied).is_empty() {
        tokio::task::yield_now().await;
    }
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert_eq!(slow(&run.source).len(), 1);
    reader.abort();
    run.finish().await;
}

#[tokio::test(start_paused = true)]
async fn one_long_drain_waits_as_events_for_room_in_the_retention() {
    let mut run = Run::start(Vec::new());
    let mut peer = run.peer().await;
    let mut long = event("sh");
    // A drain of 500 of these is about 36 MiB of JSON.
    long.args = "\u{1}".repeat(12_000).into();
    run.source.queue(FastBatch {
        trace_events: (0..500).map(|_| record(long.clone())).collect(),
        ..FastBatch::default()
    });
    sleep(2).await;
    let mut arrived = HashMap::new();
    while arrived.values().sum::<usize>() < 500 {
        let pending = run.link.delivery().pending_bytes;
        assert!(pending <= LIMITS.max_bytes + MAX_BODY_BYTES, "{pending}");
        let batch = peer.batch_with("trace_events").await;
        arrived.insert(batch["batch_id"].to_string(), events_in(&batch));
        peer.confirm(&batch);
    }
    assert_eq!(run.link.delivery().dropped_events, 0);
    run.finish().await;
}

#[tokio::test(start_paused = true)]
async fn batches_expire_while_the_control_plane_is_away() {
    let mut answers = vec![Answer::Open];
    answers.extend([Answer::Refused; 20]);
    let mut run = Run::start(answers);
    let mut peer = run.peer().await;
    run.source.queue_events(3);
    peer.batch_with("trace_events").await;
    drop(peer);
    sleep(120).await;
    let delivery = run.link.delivery();
    assert_eq!((delivery.pending_batches, delivery.pending_bytes), (0, 0));
    assert_eq!(delivery.dropped_events, 3);
    let lost: usize = lock(&run.source.lost)
        .iter()
        .map(|counts| counts.events)
        .sum();
    assert_eq!(lost, 3);
    run.finish().await;
}

#[tokio::test(start_paused = true)]
async fn something_urgent_or_a_full_queue_does_not_wait_for_the_interval() {
    for urgent in [true, false] {
        let mut run = Run::start(Vec::new());
        let mut batches = confirming(run.peer().await);
        // The fills are at 0.25 s, 1.25 s and so on: this is just after one.
        tokio::time::sleep(Duration::from_millis(2300)).await;
        let flag = if urgent {
            &run.source.urgent
        } else {
            &run.source.full
        };
        flag.store(true, Ordering::Relaxed);
        run.source.queue_events(1);
        let queued = Instant::now();
        next_with(&mut batches, "trace_events").await;
        let waited = queued.elapsed();
        assert!(waited <= Duration::from_millis(250), "{urgent} {waited:?}");
        run.finish().await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_stop_drains_four_full_batches() {
    let mut run = Run::start(Vec::new());
    let mut batches = confirming(run.peer().await);
    for _ in 0..5 {
        run.source.queue_events(500);
    }
    let source = run.source.clone();
    run.finish().await;
    let mut events = 0;
    while let Some(batch) = batches.recv().await {
        events += events_in(&batch);
    }
    assert_eq!(events, 2000);
    assert_eq!(lock(&source.queued).len(), 1);
}

#[tokio::test(start_paused = true)]
async fn unchanged_rule_lists_go_once() {
    let mut run = Run::start(Vec::new());
    *lock(&run.source.slow) = json!({
        "trace_status": {},
        "rule_stats": {"blocklist": [{"ip": "192.0.2.1", "hits": 1}]},
    });
    let mut batches = confirming(run.peer().await);
    let first = next_with(&mut batches, "trace_status").await;
    assert!(!first["rule_stats"]["blocklist"].is_null(), "{first}");
    let second = next_with(&mut batches, "trace_status").await;
    assert!(second["rule_stats"].is_null(), "{second}");
    run.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_stop_takes_the_filter_off_before_the_last_batch_and_takes_no_other() {
    let mut run = Run::start(Vec::new());
    let peer = run.peer().await;
    give_filter(&peer, &run.sink).await;
    run.source.queue_events(1);
    run.stop.cancel();
    // The last batch waits for its receipt, so the stream still listens.
    tokio::time::sleep(Duration::from_millis(100)).await;
    peer.send(command("trace:forward_filter", "{}"));
    run.task.await.expect("the stream task ends");
    assert_eq!(
        lock(&run.source.filled_under).last(),
        Some(&FilterState::Off)
    );
    let filters = lock(&run.sink.filters).clone();
    assert_eq!(
        filters,
        [FilterState::Invalid, FilterState::Off, FilterState::Off]
    );
}

#[tokio::test(start_paused = true)]
async fn the_filter_of_a_stream_ends_with_it() {
    let mut run = Run::start(Vec::new());
    let peer = run.peer().await;
    give_filter(&peer, &run.sink).await;
    drop(peer);
    let _next = run.peer().await;
    assert_eq!(
        *lock(&run.sink.filters),
        [FilterState::Invalid, FilterState::Off]
    );
    run.finish().await;
}

#[tokio::test(start_paused = true)]
async fn gzip_ends_with_the_stream_that_asked_for_it() {
    let mut run = Run::start(Vec::new());
    let first = run.peer().await;
    first.send(command("telemetry:demand", r#"{"telemetry_gzip":true}"#));
    while run.link.delivery().compression != Compression::Gzip {
        tokio::task::yield_now().await;
    }
    drop(first);
    let mut batches = confirming(run.peer().await);
    assert_eq!(run.link.delivery().compression, Compression::None);
    run.source.queue_events(1);
    let batch = next_with(&mut batches, "trace_events").await;
    assert_eq!(batch["telemetry_delivery"]["compression"], "none");
    run.finish().await;
}

#[tokio::test(start_paused = true)]
async fn waiting_for_room_does_not_count_towards_the_resend() {
    let (source, sink) = parts();
    let agent = agent(&source, &sink, Report::default());
    let (tx, mut rx) = channel();
    for _ in 0..QUEUE {
        tx.try_send(AgentMessage::default()).expect("room");
    }
    let session = Session::new(&agent, tx);
    session.retain_fast(FastBatch {
        trace_events: vec![record(event("sh"))],
        ..FastBatch::default()
    });
    let reader = async {
        sleep(5).await;
        for _ in 0..QUEUE {
            rx.recv().await.expect("a message");
        }
    };
    let (sent, ()) = tokio::join!(session.flush(), reader);
    assert!(sent);
    assert!(!session.flush().await, "just sent, so not due again");
}

/// In real time: a paused clock does not move while a call of the sink hangs.
#[tokio::test]
async fn a_busy_sink_does_not_cost_the_last_batch() {
    let mut run = Run::start(Vec::new());
    let mut batches = confirming(run.peer().await);
    let (release, held) = std::sync::mpsc::channel();
    *lock(&run.sink.held) = Some(held);
    run.source.queue_events(2);
    let started = Instant::now();
    run.stop.cancel();
    let batch = timeout(FINAL_FLUSH, next_with(&mut batches, "trace_events"));
    assert_eq!(events_in(&batch.await.expect("sent")), 2);
    let ended = timeout(FINAL_FLUSH, run.task).await;
    ended.expect("in time").expect("the stream task ends");
    assert!(started.elapsed() < FINAL_FLUSH, "{:?}", started.elapsed());
    release.send(()).expect("still held");
}

#[tokio::test]
async fn the_heartbeat_carries_the_host_facts_read_off_the_stream_task() {
    let (source, sink) = parts();
    let report = Report::default();
    let threads = report.threads.clone();
    let agent = agent(&source, &sink, report);
    let (tx, mut rx) = channel();
    let session = Session::new(&agent, tx);
    session.handle(welcome()).await.expect("the stream stays");
    let first = tokio::select! {
        never = session.heartbeat_loop() => match never {},
        first = rx.recv() => first.expect("a heartbeat"),
    };
    let Some(Kind::Heartbeat(heartbeat)) = first.kind else {
        panic!("not a heartbeat: {first:?}");
    };
    assert_eq!(heartbeat.host_info_json, br#"{"hostname":"edge-1"}"#);
    // The security data at the welcome, the host info with the heartbeat.
    let threads = lock(&threads);
    assert_eq!(threads.len(), 2);
    assert!(!threads.contains(&thread::current().id()));
}

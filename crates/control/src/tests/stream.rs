//! The life of the stream over a control plane played by the test, in paused time.

use std::{
    sync::{Arc, atomic::Ordering},
    time::Duration,
};

use serde_json::Value;
use tokio::{sync::mpsc, task::JoinHandle, time::Instant};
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
    FastBatch, Link,
    send::MAX_BODY_BYTES,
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
async fn a_drain_the_filter_thinned_out_still_counts_as_full() {
    let mut run = Run::start(Vec::new());
    let mut peer = run.peer().await;
    for _ in 0..4 {
        run.source.queue_events(10);
    }
    for batch in lock(&run.source.queued).iter_mut() {
        batch.trace_filtered = 490;
    }
    let started = Instant::now();
    for _ in 0..4 {
        let batch = peer.batch_with("trace_events").await;
        peer.confirm(&batch);
    }
    assert!(
        started.elapsed() <= Duration::from_millis(300),
        "{:?}",
        started.elapsed()
    );
    run.finish().await;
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

//! What ends with a stream, and what a stop still sends.

use std::{sync::atomic::Ordering, time::Duration};

use tokio::time::{Instant, timeout};
use wafio_host_trace_rules::FilterState;

use super::{
    downstream::{command, welcome},
    fakes::{Sink, lock},
    stream::{Answer, Peer, Run, confirming, events_in, next_with, sleep},
};
use crate::{Compression, send::FINAL_FLUSH};

/// Sends a filter the agent refuses, which is still another one than none.
async fn give_filter(peer: &Peer, sink: &Sink) {
    let given = lock(&sink.filters).len();
    peer.send(command("trace:forward_filter", "{}"));
    while lock(&sink.filters).len() == given {
        tokio::task::yield_now().await;
    }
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
async fn the_dialer_is_told_once_of_each_welcomed_stream() {
    let mut run = Run::start(Vec::new());
    for welcomed in 1..=2 {
        let peer = run.peer().await;
        peer.send(welcome());
        while run.welcomes.load(Ordering::Relaxed) < welcomed {
            tokio::task::yield_now().await;
        }
        sleep(1).await;
        assert_eq!(run.welcomes.load(Ordering::Relaxed), welcomed);
        drop(peer);
    }
    run.finish().await;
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

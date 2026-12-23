use std::sync::atomic::Ordering;

use wafio_host_bpf::{PerCpu, fake::FakeMap};
use wafio_host_model::trace::{Action, EventKind, QueueClass, Severity};
use wafio_host_trace_rules::StreamFilter;

mod load;

use super::*;
use crate::{
    RecentQuery,
    test_support::{Record, decoder, filter, kill_chains, parts, pipeline, pipeline_of},
};

fn exec(comm: &str) -> Record {
    let mut record = Record::new(EventKind::EXECVE);
    record.comm(comm.as_bytes());
    record
}

fn drained(pipeline: &Pipeline, limit: usize) -> Vec<String> {
    let mut out = Vec::new();
    pipeline.drain(limit, &mut out);
    out.iter()
        .map(|queued| queued.event.comm.to_string())
        .collect()
}

fn recent(pipeline: &Pipeline) -> Vec<Arc<TraceEvent>> {
    lock(&pipeline.recent).page(&RecentQuery::default()).records
}

#[tokio::test]
async fn a_record_reaches_the_recent_events_and_the_queue() {
    let (pipeline, _background) = pipeline();
    pipeline.ingest(&decoder(), exec("bash").bytes());
    pipeline.ingest(&decoder(), &[0; 10]);
    assert_eq!(recent(&pipeline).len(), 1);
    let mut out = Vec::new();
    pipeline.drain(10, &mut out);
    let queued = out.first().expect("one event");
    assert_eq!(
        (queued.class, queued.container.is_none()),
        (QueueClass::Significant, true)
    );
    assert!(Arc::ptr_eq(&queued.event, &recent(&pipeline)[0]));
    assert_eq!(pipeline.decoded.load(Ordering::Relaxed), 1);
    assert_eq!(pipeline.undecodable.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn a_held_event_reaches_the_recent_events_only() {
    let (pipeline, _background) = pipeline();
    pipeline.forward.set(filter());
    pipeline.ingest(&decoder(), exec("quiet").severity(3).bytes());
    assert_eq!(recent(&pipeline).len(), 1);
    let queue = lock(&pipeline.queue);
    assert_eq!(
        (queue.len(), queue.urgent(), queue.lost().total()),
        (0, false, 0)
    );
    assert_eq!(pipeline.forward.state().suppressed, 1);
}

#[tokio::test]
async fn an_event_queued_without_a_filter_is_decided_when_it_leaves() {
    let (pipeline, _background) = pipeline();
    for comm in ["quiet", "one", "quiet", "two", "three"] {
        pipeline.ingest(&decoder(), exec(comm).bytes());
    }
    pipeline.forward.set(filter());
    // Those held back do not count against the batch.
    assert_eq!(drained(&pipeline, 2), ["one", "two"]);
    assert_eq!(drained(&pipeline, 2), ["three"]);
    assert_eq!(pipeline.forward.state().suppressed, 2);
}

#[tokio::test]
async fn an_event_is_counted_once_under_the_filter_that_let_it_through() {
    let (pipeline, _background) = pipeline();
    pipeline.forward.set(filter());
    pipeline.ingest(&decoder(), exec("one").bytes());
    pipeline.forward.set(StreamFilter::Off);
    assert_eq!(drained(&pipeline, 2), ["one"]);
    assert_eq!(pipeline.forward.state().suppressed, 0);
}

#[tokio::test]
async fn an_event_of_a_container_not_seen_yet_is_decided_when_it_leaves() {
    let (pipeline, _background) = pipeline();
    pipeline.forward.set(filter());
    pipeline.ingest(&decoder(), exec("quiet").cgroup(987_654).bytes());
    assert_eq!(lock(&pipeline.queue).len(), 1);
    assert_eq!(pipeline.forward.state().suppressed, 0);
    assert!(drained(&pipeline, 10).is_empty());
    assert_eq!(pipeline.forward.state().suppressed, 1);
}

#[tokio::test]
async fn a_chain_that_completes_marks_the_event_before_it_is_stored() {
    let (pipeline, _background) = pipeline();
    pipeline.chains.replace(kill_chains(), || {});
    let mut open = Record::new(EventKind::OPENAT);
    open.filename(b"/tmp/x").process_start(1);
    pipeline.ingest(&decoder(), open.bytes());
    pipeline.ingest(&decoder(), exec("sh").process_start(1).bytes());
    let events = recent(&pipeline);
    let actions: Vec<_> = events.iter().map(|event| event.action).collect();
    assert_eq!(actions, [Action::Monitor, Action::Kill]);
    assert_eq!(pipeline.enforcer.status().chain_kills, 1);
}

#[tokio::test]
async fn a_loss_in_the_kernel_becomes_an_event_and_is_booked() {
    let (mut parts, _background) = parts();
    let dropped = FakeMap::<u32, PerCpu<u64>>::array(32);
    parts.maps.dropped = dropped.clone().boxed();
    let pipeline = pipeline_of(parts);
    let mut watch = pipeline.watch();
    let now = Timestamp::from_unix_nanos(1_000_000_000_000);
    pipeline.check_losses(&mut watch, "boot", now);
    assert!(recent(&pipeline).is_empty());
    dropped
        .clone()
        .boxed()
        .insert(&0, &PerCpu(vec![2, 3]))
        .expect("a slot");
    pipeline.check_losses(&mut watch, "boot", now);
    let events = recent(&pipeline);
    let event = events.first().expect("the report");
    assert_eq!(
        (event.name, event.severity),
        ("trace_events_lost", Severity::Medium)
    );
    assert_eq!(&*event.id, "boot-loss-1000000000000");
    assert_eq!(lock(&pipeline.queue).len(), 1);
    assert_eq!(
        lock(&pipeline.history).recent(now),
        (
            ClassCounts {
                significant: 5,
                ..ClassCounts::default()
            },
            Some(now)
        )
    );
}

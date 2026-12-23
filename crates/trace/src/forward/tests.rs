use wafio_host_model::trace::{Category, EventKind, Severity};

use super::*;
use crate::test_support::filter;

fn exec(comm: &str) -> TraceEvent {
    TraceEvent {
        kind: EventKind::EXECVE,
        name: "execve",
        category: Category::PROCESS,
        comm: comm.into(),
        ..TraceEvent::default()
    }
}

#[test]
fn without_a_filter_every_event_is_sent() {
    let forward = Forward::default();
    assert_eq!(forward.decide(&exec("quiet"), None), (true, 0));
    let state = forward.state();
    assert_eq!((state.state, state.digest.as_str()), (FilterState::Off, ""));
    assert_eq!(forward.report(), ForwardReport::default());
}

#[test]
fn held_events_are_counted_and_their_rule_hits_reported_once() {
    let forward = Forward::default();
    forward.set(filter());
    assert_eq!(forward.decide(&exec("bash"), None), (true, 1));
    assert_eq!(forward.decide(&exec("quiet"), None), (false, 1));
    assert_eq!(forward.decide(&exec("quiet"), None), (false, 1));
    let read = TraceEvent {
        kind: EventKind::OPENAT,
        name: "openat",
        category: Category::FILE,
        severity: Severity::Info,
        filename: "/usr/lib/libc.so.6".into(),
        ..TraceEvent::default()
    };
    assert!(!forward.decide(&read, None).0);
    let state = forward.state();
    assert_eq!((state.suppressed, state.unstored), (2, 1));
    let report = forward.report();
    assert_eq!(report.digest, "d8f837b62d19774eb979e19b02d64b2a");
    assert_eq!(
        report.rule_hits,
        BTreeMap::from([("r-quiet".to_owned(), 2)])
    );
    assert!(forward.report().rule_hits.is_empty());
}

#[test]
fn a_report_carries_a_bounded_count_and_the_end_of_a_stream_keeps_the_rest() {
    let forward = Forward::default();
    forward.set(filter());
    let quiet = exec("quiet");
    for _ in 0..MAX_HITS + 5 {
        forward.decide(&quiet, None);
    }
    forward.set(StreamFilter::Off);
    assert_eq!(forward.decide(&quiet, None), (true, 2));
    let first = forward.report();
    assert_eq!(first.digest, "");
    assert_eq!(first.rule_hits.get("r-quiet"), Some(&MAX_HITS));
    assert_eq!(forward.report().rule_hits.get("r-quiet"), Some(&5));
    assert!(forward.report().rule_hits.is_empty());
}

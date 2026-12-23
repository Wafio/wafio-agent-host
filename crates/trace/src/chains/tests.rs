use wafio_host_model::trace::{Category, EventKind};
use wafio_host_trace_rules::StreamFilter;

use super::*;
use crate::test_support::{filter, kill_chains};

fn event(kind: u32, name: &'static str, comm: &str) -> TraceEvent {
    TraceEvent {
        kind,
        name,
        category: Category::PROCESS,
        comm: comm.into(),
        pid: 4242,
        process_start_ns: 1,
        ..TraceEvent::default()
    }
}

fn completes(steps: Option<Steps<'_>>) -> bool {
    let completed = |step: &ChainStep| matches!(step, ChainStep::Complete(_));
    steps.is_some_and(|held| held.steps.iter().any(completed))
}

#[test]
fn the_same_chains_again_keep_their_progress() {
    let chains = Chains::new();
    let unchanged = || panic!("nothing was replaced");
    assert!(!chains.replace(Vec::new(), unchanged));
    let locked = || assert!(chains.tracker.try_lock().is_err());
    assert!(chains.replace(kill_chains(), locked));
    assert_eq!(chains.len(), 1);
    let open = event(EventKind::OPENAT, "openat", "sh");
    let exec = event(EventKind::EXECVE, "execve", "sh");
    assert!(!completes(chains.observe(&open, None)));
    assert!(!chains.replace(kill_chains(), unchanged));
    let held = chains.observe(&exec, None).expect("the last stage");
    assert!(chains.tracker.try_lock().is_err());
    assert!(completes(Some(held)));

    assert!(!completes(chains.observe(&open, None)));
    assert!(chains.replace(Vec::new(), || {}));
    assert!(chains.observe(&exec, None).is_none());
    assert!(!chains.can_arm());
}

#[test]
fn an_event_of_no_stage_and_a_suppressed_one_move_nothing() {
    let chains = Chains::new();
    chains.replace(kill_chains(), || {});
    let other = event(EventKind::SETUID, "setuid", "sh");
    assert!(chains.observe(&other, None).is_none());
    let StreamFilter::Active(filter) = filter() else {
        panic!("an active filter");
    };
    let open = event(EventKind::OPENAT, "openat", "quiet");
    let exec = event(EventKind::EXECVE, "execve", "quiet");
    assert!(chains.observe(&open, Some(&filter)).is_none());
    assert!(!completes(chains.observe(&exec, Some(&filter))));
}

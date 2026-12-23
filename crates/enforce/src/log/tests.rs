use std::time::Instant;

use wafio_host_model::Timestamp;
use wafio_host_model::trace::{
    Action, EnforcementEntry, EnforcementMode, SignalOutcome, TraceEvent,
};

use super::{Labels, Log, MAX_ENTRIES, OUTCOME_HOLD};
use crate::outcomes::KillFailure;

fn event(pid: u32, policy_id: u32) -> TraceEvent {
    TraceEvent {
        pid,
        policy_id,
        timestamp: Timestamp::from_unix_nanos(i64::from(pid) * 1000),
        ..TraceEvent::default()
    }
}

fn labels(name: &str) -> Labels {
    Labels {
        policy_name: name.into(),
        severity: "high".into(),
        ..Labels::default()
    }
}

fn push(log: &mut Log, action: Action, pid: u32, awaiting: Option<Instant>) {
    let mode = EnforcementMode::Userspace;
    log.push(
        labels("p").entry(1, action, mode, event(pid, 1)),
        awaiting,
        false,
    );
}

fn push_chain(log: &mut Log, pid: u32, step_denied: bool) {
    let mode = EnforcementMode::Correlation;
    let entry = labels("Correlation: drop and run").entry(0, Action::Kill, mode, event(pid, 0));
    log.push(entry, Some(Instant::now()), step_denied);
}

fn drain(log: &mut Log, limit: usize, now: Instant) -> Vec<EnforcementEntry> {
    let mut out = Vec::new();
    log.drain(limit, now, &mut out);
    out
}

fn pids(entries: &[EnforcementEntry]) -> Vec<u32> {
    entries.iter().map(|entry| entry.event.pid).collect()
}

#[test]
fn each_row_has_its_own_time() {
    let mut log = Log::default();
    for pid in 0..100 {
        push(&mut log, Action::Alert, pid, None);
    }
    let stamps: Vec<i64> = (drain(&mut log, 0, Instant::now()).iter())
        .map(|entry| entry.timestamp.unix_nanos())
        .collect();
    assert!(stamps.windows(2).all(|pair| pair[0] < pair[1]));
    assert!(stamps.iter().all(|stamp| stamp % 1000 == 0), "microseconds");
}

#[test]
fn a_kill_row_holds_the_queue_until_its_result() {
    let mut log = Log::default();
    let now = Instant::now();
    push(&mut log, Action::Alert, 1, None);
    push(&mut log, Action::Kill, 2, Some(now));
    push(&mut log, Action::Alert, 3, None);
    assert_eq!(pids(&drain(&mut log, 0, now)), [1]);
    assert!(!log.pending(now));
    assert!(drain(&mut log, 0, now).is_empty());

    log.outcome(&event(2, 1), Ok(()), Labels::default());
    assert!(log.pending(now));
    let sent = drain(&mut log, 0, now);
    assert_eq!(pids(&sent), [2, 3]);
    assert!(sent[0].success);
    assert_eq!(sent[0].event.signal_outcome, Some(SignalOutcome::Accepted));
}

#[test]
fn after_the_hold_a_kill_row_goes_as_requested_and_its_result_follows_under_the_same_name() {
    let mut log = Log::default();
    let now = Instant::now();
    push(&mut log, Action::Kill, 2, Some(now));
    push(&mut log, Action::Alert, 3, None);
    let sent = drain(&mut log, 0, now + OUTCOME_HOLD);
    assert_eq!(pids(&sent), [2, 3]);
    assert_eq!(sent[0].event.signal_outcome, Some(SignalOutcome::Requested));
    assert!(!sent[0].success);

    let failure = KillFailure::failed("deferred signal failed: -3");
    log.outcome(&event(2, 1), Err(&failure), labels("renamed since"));
    let late = drain(&mut log, 0, now);
    assert_eq!(late[0].mode, EnforcementMode::DeferredOutcome);
    assert_eq!(late[0].policy_name, "p");
    assert_eq!(late[0].failure_reason, "deferred signal failed: -3");
    // The sent row names one result; another takes the policy as it is now.
    log.outcome(&event(2, 1), Err(&failure), labels("renamed since"));
    assert_eq!(drain(&mut log, 0, now)[0].policy_name, "renamed since");
}

#[test]
fn a_released_hold_sends_a_waiting_kill_at_once() {
    let mut log = Log::default();
    let now = Instant::now();
    push(&mut log, Action::Kill, 2, Some(now));
    log.release_hold();
    assert!(log.pending(now));
    let sent = drain(&mut log, 0, now);
    assert_eq!(sent[0].event.signal_outcome, Some(SignalOutcome::Requested));
}

#[test]
fn a_drain_takes_no_more_than_its_limit() {
    let mut log = Log::default();
    for pid in 0..5 {
        push(&mut log, Action::Alert, pid, None);
    }
    assert_eq!(pids(&drain(&mut log, 2, Instant::now())), [0, 1]);
    assert_eq!(pids(&drain(&mut log, 0, Instant::now())), [2, 3, 4]);
}

#[test]
fn a_step_that_was_denied_to_a_process_that_exited_is_blocked() {
    for (denied, outcome, success) in [
        (true, SignalOutcome::Blocked, true),
        (false, SignalOutcome::Failed, false),
    ] {
        for sent_first in [false, true] {
            let mut log = Log::default();
            push_chain(&mut log, 7, denied);
            if sent_first {
                log.release_hold();
                assert_eq!(drain(&mut log, 0, Instant::now()).len(), 1);
            }
            let exited = KillFailure::exited();
            log.outcome(&event(7, 0), Err(&exited), Labels::default());
            let entry = log.recent(1).remove(0);
            assert_eq!(entry.event.signal_outcome, Some(outcome), "denied={denied}");
            assert_eq!(entry.success, success);
            assert_eq!(entry.policy_name, "Correlation: drop and run");
        }
    }
}

#[test]
fn a_kernel_request_marks_the_row_and_keeps_a_chain_a_chain() {
    let mut log = Log::default();
    push(&mut log, Action::Kill, 2, Some(Instant::now()));
    push_chain(&mut log, 3, false);
    log.requested(&event(2, 1));
    log.requested(&event(3, 0));
    let sent = drain(&mut log, 0, Instant::now());
    assert_eq!(
        sent.iter().map(|entry| entry.mode).collect::<Vec<_>>(),
        [EnforcementMode::Deferred, EnforcementMode::Correlation]
    );
    for entry in &sent {
        assert_eq!(entry.event.signal_outcome, Some(SignalOutcome::Requested));
        assert!(!entry.success);
    }
    let failure = KillFailure::expired("deferred termination expired before a covered hook");
    log.outcome(&event(3, 0), Err(&failure), Labels::default());
    let late = drain(&mut log, 0, Instant::now());
    assert_eq!(late[0].policy_name, "Correlation: drop and run");
    assert_eq!(late[0].event.signal_outcome, Some(SignalOutcome::Expired));
}

#[test]
fn a_repeated_match_leaves_one_row_and_a_chain_keeps_its_own() {
    let mut log = Log::default();
    push(&mut log, Action::Kill, 2, Some(Instant::now()));
    push_chain(&mut log, 3, false);
    log.coalesced(&event(2, 1));
    log.coalesced(&event(3, 0));
    let sent = drain(&mut log, 0, Instant::now());
    assert_eq!(pids(&sent), [3]);
    assert_eq!(sent[0].event.signal_outcome, Some(SignalOutcome::Requested));
}

#[test]
fn the_newest_rows_show_first_and_clearing_loses_nothing_that_was_not_sent() {
    let mut log = Log::default();
    for pid in 0..4 {
        push(&mut log, Action::Alert, pid, None);
    }
    drain(&mut log, 2, Instant::now());
    assert_eq!(pids(&log.recent(0)), [3, 2, 1, 0]);
    assert_eq!(pids(&log.recent(2)), [3, 2]);

    log.clear();
    assert!(log.recent(0).is_empty());
    push(&mut log, Action::Alert, 9, None);
    assert_eq!(pids(&log.recent(0)), [9]);
    assert_eq!(pids(&drain(&mut log, 0, Instant::now())), [2, 3, 9]);
    assert_eq!(log.dropped(), 0);
    assert_eq!(log.rows.len(), 1, "a cleared row goes once it is sent");
}

#[test]
fn a_full_log_drops_alerts_before_kills_and_counts_what_it_lost() {
    let mut log = Log::default();
    push(&mut log, Action::Kill, 1, None);
    let flood = u32::try_from(MAX_ENTRIES).unwrap() + 10;
    for pid in 100..100 + flood {
        push(&mut log, Action::Alert, pid, None);
    }
    assert_eq!(log.rows.len(), MAX_ENTRIES);
    assert_eq!(log.dropped(), 11);
    let sent = drain(&mut log, 0, Instant::now());
    assert_eq!(sent[0].event.pid, 1, "the kill is still there");
    assert_eq!(sent[1].event.pid, 111, "the oldest alerts went");

    // A row that was sent makes room without a loss.
    push(&mut log, Action::Alert, 5, None);
    assert_eq!(log.dropped(), 11);
}

#[test]
fn the_memory_of_sent_kills_is_bounded() {
    let mut log = Log::default();
    log.release_hold();
    let kills = u32::try_from(MAX_ENTRIES).unwrap() + 10;
    for pid in 0..kills {
        push(&mut log, Action::Kill, pid, Some(Instant::now()));
        drain(&mut log, 0, Instant::now());
    }
    assert_eq!(log.unsettled.len(), MAX_ENTRIES);
}

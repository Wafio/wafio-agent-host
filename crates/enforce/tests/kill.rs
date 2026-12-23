//! Kills the agent decides itself: the signal through a pidfd, and the one left to the kernel.

mod support;

use std::process::{Child, Command};
use std::sync::mpsc::channel;
use std::time::{Duration, Instant};

use support::{Host, PID, START_NS, Setup, event, now_ns, policy};
use wafio_host_bpf::Map;
use wafio_host_bpf::abi::{DEFERRED_DONE, DEFERRED_NEW, DEFERRED_PENDING, DeferredSignal};
use wafio_host_enforce::KillOutcome;
use wafio_host_model::trace::{
    Action, EnforcementEntry, EnforcementMode, SignalOutcome, TraceEvent,
};

use wafio_host_protect::ProtectSettings;

const SECOND: u64 = 1_000_000_000;

async fn killing(setup: Setup) -> Host {
    let host = setup.start().await;
    host.replace(vec![policy(4, "kill")]);
    host
}

/// Without pidfd signals every kill goes to the kernel.
async fn deferring() -> Host {
    let setup = Setup {
        supported: false,
        outcome: KillOutcome::Unverified("no pidfd".into()),
        ..Setup::default()
    };
    killing(setup).await
}

fn act(host: &Host, mut event: TraceEvent) -> TraceEvent {
    host.enforcer.on_event(&mut event);
    event
}

fn drain(host: &Host) -> Vec<EnforcementEntry> {
    let mut rows = Vec::new();
    host.enforcer.drain_log(0, &mut rows);
    rows
}

fn request(host: &Host) -> DeferredSignal {
    host.deferred.entries()[0].1
}

/// What the trace program does with a request.
fn answer(host: &Host, state: u64, result: i32) {
    let written = DeferredSignal {
        state,
        result,
        ..request(host)
    };
    host.deferred.clone().insert(&PID, &written).unwrap();
}

fn outcomes(host: &Host) -> Vec<TraceEvent> {
    let mut out = Vec::new();
    host.enforcer.take_outcomes(&mut out);
    out
}

#[tokio::test]
async fn a_kill_goes_to_the_checked_process() {
    let host = killing(Setup::default()).await;
    let event = act(&host, event("execve"));
    assert_eq!((event.action, event.policy_id), (Action::Kill, 4));
    assert_eq!(event.signal_outcome, Some(SignalOutcome::Accepted));
    assert_eq!(host.signals.killed(), [(PID, START_NS)]);
    let rows = drain(&host);
    assert_eq!(rows.len(), 1);
    assert_eq!(
        (rows[0].success, rows[0].mode),
        (true, EnforcementMode::Userspace)
    );
    assert!(host.deferred.entries().is_empty());
}

#[tokio::test]
async fn a_protected_process_is_never_signalled_and_the_reason_is_recorded() {
    let host = killing(Setup::default()).await;
    for (pid, reason) in [
        (1, "pid 1".to_owned()),
        (std::process::id(), "the agent itself".to_owned()),
    ] {
        let event = act(
            &host,
            TraceEvent {
                pid,
                ..event("execve")
            },
        );
        assert_eq!(event.signal_outcome, Some(SignalOutcome::Failed));
        let row = drain(&host).remove(0);
        assert!(!row.success);
        assert_eq!(
            row.failure_reason,
            format!("refusing to kill protected process: {reason}")
        );
    }
    assert!(host.signals.killed().is_empty());
    assert!(host.deferred.entries().is_empty());
}

#[tokio::test]
async fn a_signal_that_did_not_go_through_says_why() {
    for (outcome, reason) in [
        (KillOutcome::Exited, "process exited before kill"),
        (
            KillOutcome::Failed("pidfd_send_signal: not permitted".into()),
            "pidfd_send_signal: not permitted",
        ),
    ] {
        let host = killing(Setup {
            outcome,
            ..Setup::default()
        })
        .await;
        let event = act(&host, event("execve"));
        assert_eq!(event.signal_outcome, Some(SignalOutcome::Failed));
        let row = drain(&host).remove(0);
        assert_eq!((row.success, row.failure_reason.as_str()), (false, reason));
        assert!(
            host.deferred.entries().is_empty(),
            "nothing left to the kernel"
        );
    }
}

#[tokio::test]
async fn a_process_that_cannot_be_checked_is_left_to_the_kernel_with_its_identity() {
    let host = deferring().await;
    let asked = act(&host, event("execve"));
    assert_eq!(asked.signal_outcome, Some(SignalOutcome::Requested));
    let expected = DeferredSignal {
        process_start_ns: START_NS,
        expires_ns: asked.monotonic_ns + SECOND,
        state: DEFERRED_NEW,
        result: DEFERRED_PENDING,
        policy_id: 4,
        tgid: PID,
        pad: 0,
    };
    assert_eq!(host.deferred.entries(), [(PID, expected)]);
    let rows = drain(&host);
    assert_eq!(rows.len(), 1);
    assert_eq!(
        (rows[0].mode, rows[0].success),
        (EnforcementMode::Deferred, false)
    );
    assert_eq!(rows[0].event.signal_outcome, Some(SignalOutcome::Requested));
    assert!(outcomes(&host).is_empty(), "no result yet");
}

#[tokio::test]
async fn a_second_event_of_the_process_asks_nothing_new() {
    let host = deferring().await;
    act(&host, event("execve"));
    let first = request(&host);
    let again = act(&host, event("execve"));
    assert_eq!(again.signal_outcome, Some(SignalOutcome::Requested));
    assert_eq!(request(&host), first);
    assert_eq!(drain(&host).len(), 1);
}

#[tokio::test]
async fn the_result_of_the_kernel_completes_the_event_and_the_log() {
    let cases = [
        (DEFERRED_DONE, 0, SignalOutcome::Accepted, 0, ""),
        (
            DEFERRED_DONE,
            -1,
            SignalOutcome::Failed,
            -1,
            "deferred signal refused (-1): protected process or not permitted",
        ),
        (
            DEFERRED_DONE,
            -3,
            SignalOutcome::Failed,
            -3,
            "deferred signal failed: -3",
        ),
        (
            DEFERRED_DONE,
            -110,
            SignalOutcome::Expired,
            0,
            "deferred termination expired before a covered hook",
        ),
    ];
    for (state, result, outcome, error, reason) in cases {
        for sent_first in [false, true] {
            let host = deferring().await;
            let asked = act(&host, event("execve"));
            if sent_first {
                assert_eq!(drain(&host).len(), 1);
            }
            answer(&host, state, result);
            let updates = outcomes(&host);
            assert_eq!(updates.len(), 1);
            let update = &updates[0];
            assert!(update.outcome_update);
            assert_eq!(update.timestamp, asked.timestamp);
            assert_eq!(
                (update.signal_outcome, update.signal_error),
                (Some(outcome), error)
            );
            assert!(host.deferred.entries().is_empty());

            let row = drain(&host).remove(0);
            let mode = if sent_first {
                EnforcementMode::DeferredOutcome
            } else {
                EnforcementMode::Deferred
            };
            assert_eq!((row.mode, row.policy_name.as_str()), (mode, "policy 4"));
            assert_eq!(row.failure_reason, reason);
            assert_eq!(row.success, reason.is_empty());
            assert_eq!(row.event.signal_outcome, Some(outcome));
            assert!(outcomes(&host).is_empty(), "reported once");
        }
    }
}

#[tokio::test]
async fn a_request_that_no_hook_saw_expires() {
    let host = deferring().await;
    act(&host, event("execve"));
    let past = DeferredSignal {
        expires_ns: 1,
        ..request(&host)
    };
    host.deferred.clone().insert(&PID, &past).unwrap();
    assert_eq!(
        outcomes(&host)[0].signal_outcome,
        Some(SignalOutcome::Expired)
    );
}

#[tokio::test]
async fn a_reused_process_id_settles_the_old_request_and_asks_anew() {
    let host = deferring().await;
    act(&host, event("execve"));
    let later = TraceEvent {
        process_start_ns: START_NS + SECOND,
        ..event("execve")
    };
    act(&host, later);
    assert_eq!(request(&host).process_start_ns, START_NS + SECOND);
    let updates = outcomes(&host);
    assert_eq!(updates.len(), 1);
    assert_eq!(updates[0].process_start_ns, START_NS);
    assert_eq!(updates[0].signal_outcome, Some(SignalOutcome::Expired));
}

#[tokio::test]
async fn an_event_of_the_earlier_process_read_late_leaves_the_newer_request() {
    let host = deferring().await;
    let newer = TraceEvent {
        process_start_ns: START_NS + SECOND,
        ..event("execve")
    };
    act(&host, newer);
    let waiting = request(&host);
    let older = act(&host, event("execve"));
    assert_eq!(older.signal_outcome, Some(SignalOutcome::Failed));
    assert_eq!(request(&host), waiting);
    assert!(outcomes(&host).is_empty());
    assert_eq!(drain(&host)[1].failure_reason, "process exited before kill");
}

#[tokio::test]
async fn a_request_that_cannot_be_removed_stays_to_be_collected() {
    let host = deferring().await;
    act(&host, event("execve"));
    host.deferred.fail_after(0);
    let later = TraceEvent {
        process_start_ns: START_NS + SECOND,
        ..event("execve")
    };
    assert_eq!(
        act(&host, later).signal_outcome,
        Some(SignalOutcome::Failed)
    );
    host.deferred.heal();
    answer(&host, DEFERRED_DONE, 0);
    let updates = outcomes(&host);
    assert_eq!(updates.len(), 1);
    assert_eq!(
        (updates[0].process_start_ns, updates[0].signal_outcome),
        (START_NS, Some(SignalOutcome::Accepted))
    );
    assert!(host.deferred.entries().is_empty());
}

#[tokio::test]
async fn nothing_is_left_to_the_kernel_for_a_process_it_could_mistake() {
    let stale = now_ns() - 2 * SECOND;
    type Change = fn(&mut TraceEvent, u64);
    let cases: [(Change, SignalOutcome, &str); 4] = [
        (
            |event, _| event.process_start_ns = 0,
            SignalOutcome::Failed,
            "stable process identity unavailable",
        ),
        (
            |event, stale| event.monotonic_ns = stale,
            SignalOutcome::Expired,
            "event expired before deferred request",
        ),
        (
            |event, _| event.monotonic_ns += 60 * SECOND,
            SignalOutcome::Expired,
            "event expired before deferred request",
        ),
        (
            |event, _| event.monotonic_ns = 0,
            SignalOutcome::Expired,
            "event expired before deferred request",
        ),
    ];
    for (change, outcome, reason) in cases {
        let host = deferring().await;
        let mut changed = event("execve");
        change(&mut changed, stale);
        assert_eq!(act(&host, changed).signal_outcome, Some(outcome));
        assert!(host.deferred.entries().is_empty());
        assert_eq!(drain(&host)[0].failure_reason, reason);
    }
}

#[tokio::test]
async fn a_trace_object_without_the_map_cannot_defer() {
    let host = killing(Setup {
        deferred: false,
        outcome: KillOutcome::Unverified("event has no process start time".into()),
        ..Setup::default()
    })
    .await;
    act(&host, event("execve"));
    assert_eq!(
        drain(&host)[0].failure_reason,
        "deferred termination unsupported by loaded trace object"
    );
}

#[tokio::test]
async fn a_kill_row_waits_for_its_result_until_the_hold_is_released() {
    let host = killing(Setup::default()).await;
    let enforcer = host.enforcer.clone();
    host.signals.during_the_next_signal(move || {
        assert!(!enforcer.log_pending(), "the row waits");
        enforcer.release_outcome_hold();
        assert!(enforcer.log_pending());
    });
    act(&host, event("execve"));
    assert_eq!(host.signals.killed().len(), 1);
    assert_eq!(drain(&host).len(), 1);
    assert!(!host.enforcer.log_pending());
}

/// A process that runs a file by a protected path, but with a loader variable, so it may be killed.
struct Lookalike(Child);

impl Lookalike {
    fn start(program: &std::path::Path) -> Self {
        let child = Command::new(program)
            .arg("60")
            .env("LD_LIBRARY_PATH", "/nowhere")
            .spawn()
            .unwrap();
        let link = format!("/proc/{}/exe", child.id());
        // The spawn can return while the child still shows this binary.
        while std::fs::read_link(&link).unwrap() != program {
            std::thread::yield_now();
        }
        Self(child)
    }
}

impl Drop for Lookalike {
    fn drop(&mut self) {
        _ = self.0.kill();
        _ = self.0.wait();
    }
}

#[tokio::test]
async fn a_check_that_takes_long_does_not_hold_up_the_events_and_its_result_follows() {
    let program = std::fs::canonicalize("/bin/sleep").unwrap();
    let host = killing(Setup {
        protect: ProtectSettings {
            exe_paths: vec![program.clone()],
            ..ProtectSettings::default()
        },
        ..Setup::default()
    })
    .await;
    let target = Lookalike::start(&program);
    let (release, released) = channel::<()>();
    host.signals.during_the_next_signal(move || {
        _ = released.recv();
    });
    let begun = Instant::now();
    let asked = act(
        &host,
        TraceEvent {
            pid: target.0.id(),
            ..event("execve")
        },
    );
    assert!(begun.elapsed() < Duration::from_secs(5));
    assert_eq!(asked.signal_outcome, Some(SignalOutcome::Requested));
    assert!(outcomes(&host).is_empty());

    drop(release);
    let update = loop {
        if let Some(update) = outcomes(&host).pop() {
            break update;
        }
        assert!(begun.elapsed() < Duration::from_secs(10));
        std::thread::sleep(Duration::from_millis(1));
    };
    assert!(update.outcome_update);
    assert_eq!(update.signal_outcome, Some(SignalOutcome::Accepted));
    assert_eq!(host.signals.killed(), [(target.0.id(), START_NS)]);
    let rows = drain(&host);
    assert_eq!(rows.len(), 1);
    assert!(rows[0].success);
}

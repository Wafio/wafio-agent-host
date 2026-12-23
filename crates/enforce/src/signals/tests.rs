use std::process::{Child, Command};

use rustix::process::{Pid, WaitId, WaitIdOptions, waitid};
use wafio_host_protect::ProcessRef;

use super::{KillOutcome, PidfdSignals, Signals, stat_start_ticks};

fn sleeper() -> (Child, u64) {
    let child = Command::new("sleep").arg("30").spawn().unwrap();
    let stat = std::fs::read(format!("/proc/{}/stat", child.id())).unwrap();
    let start_ns = stat_start_ticks(&stat).unwrap() * 10_000_000;
    (child, start_ns)
}

fn process(child: &Child, start_ns: u64) -> ProcessRef<'_> {
    ProcessRef {
        pid: child.id(),
        start_ns,
        comm: "sleep",
    }
}

#[test]
fn the_process_with_the_start_time_of_the_event_is_killed() {
    let signals = PidfdSignals::detect();
    assert!(signals.supported(), "the build host has pidfd signals");
    let (mut child, start_ns) = sleeper();
    assert_eq!(
        signals.kill(process(&child, start_ns)),
        KillOutcome::Accepted
    );
    assert!(!child.wait().unwrap().success());
}

#[test]
fn a_process_that_cannot_be_told_apart_is_left_alone() {
    let signals = PidfdSignals::detect();
    let (mut child, start_ns) = sleeper();
    for other in [start_ns + 1_000_000_000, 0] {
        let outcome = signals.kill(process(&child, other));
        assert!(matches!(outcome, KillOutcome::Unverified(_)), "{outcome:?}");
        assert!(child.try_wait().unwrap().is_none(), "still running");
    }
    child.kill().unwrap();
    child.wait().unwrap();
}

#[test]
fn a_start_time_mismatch_of_a_process_that_ended_is_an_exit() {
    let signals = PidfdSignals::detect();
    let (mut child, start_ns) = sleeper();
    child.kill().unwrap();
    // Ended and not reaped: the id and its stat stay.
    waitid(
        WaitId::Pid(Pid::from_child(&child)),
        WaitIdOptions::EXITED | WaitIdOptions::NOWAIT,
    )
    .unwrap();
    let other = start_ns + 1_000_000_000;
    assert_eq!(signals.kill(process(&child, other)), KillOutcome::Exited);
    child.wait().unwrap();
}

#[test]
fn a_process_that_is_gone_is_reported_as_exited() {
    let signals = PidfdSignals::detect();
    let (mut child, start_ns) = sleeper();
    child.kill().unwrap();
    child.wait().unwrap();
    assert_eq!(signals.kill(process(&child, start_ns)), KillOutcome::Exited);
}

#[test]
fn a_name_with_spaces_and_parentheses_does_not_shift_the_fields() {
    let stat = b"41 (a) b (c) S 1 41 41 0 -1 4194304 1 0 0 0 0 0 0 0 20 0 1 0 8877 0 0";
    assert_eq!(stat_start_ticks(stat), Some(8877));
    assert_eq!(stat_start_ticks(b"41 (cut off"), None);
}

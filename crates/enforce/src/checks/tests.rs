use std::sync::mpsc::{Receiver, Sender, channel};

use super::*;

/// A check that answers once its sender is used or dropped.
fn held() -> (Sender<()>, impl FnOnce() -> u32 + Send + 'static) {
    let (release, wait): (Sender<()>, Receiver<()>) = channel();
    (release, move || {
        _ = wait.recv();
        7
    })
}

fn wait_until_idle(checks: &Checks) {
    let start = Instant::now();
    while lock(&checks.running).total > 0 {
        assert!(start.elapsed() < Duration::from_secs(10));
        thread::sleep(Duration::from_millis(1));
    }
}

#[test]
fn a_result_reaches_the_caller_or_late_but_never_both() {
    let checks = Checks::default();
    let (late, late_results) = channel();
    let (release, check) = held();
    let to_late = late.clone();
    assert_eq!(
        checks.run(5, check, move |result| to_late.send(result).unwrap()),
        Checked::Pending
    );
    assert!(late_results.try_recv().is_err());
    release.send(()).unwrap();
    assert_eq!(
        late_results.recv_timeout(Duration::from_secs(10)).unwrap(),
        7
    );
    wait_until_idle(&checks);

    // The short wait after a stall is too short to rely on in a test.
    lock(&checks.running).stalled = None;
    if checks.run(5, || 8, move |result| late.send(result).unwrap()) == Checked::Done(8) {
        assert!(late_results.recv_timeout(Duration::from_secs(10)).is_err());
    }
}

#[test]
fn checks_that_do_not_answer_are_bounded_and_make_the_next_wait_short() {
    let checks = Checks::default();
    let mut held_back = Vec::new();
    let mut start = |key| {
        let (release, check) = held();
        held_back.push(release);
        checks.run(key, check, |_| ())
    };
    assert_eq!(start(5), Checked::Pending);
    let begun = Instant::now();
    assert_eq!(start(5), Checked::Pending);
    assert_eq!(start(5), Checked::Refused, "a third for one process");
    for key in 100..162 {
        assert_eq!(start(key), Checked::Pending);
    }
    assert_eq!(start(200), Checked::Refused, "one more than all may be");
    // 63 full waits are more than three seconds.
    assert!(begun.elapsed() < Duration::from_secs(3));
    drop(held_back);
    wait_until_idle(&checks);
    assert!(lock(&checks.running).by_key.is_empty());
}

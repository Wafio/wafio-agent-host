use std::{cell::RefCell, time::Instant};

use super::*;

const LONG: Duration = Duration::from_secs(60);

#[test]
fn a_stop_wakes_a_sleep_and_stays_up_for_every_clone() {
    let stop = Stop::new().unwrap();
    assert!(!stop.sleep(Duration::ZERO).unwrap());

    let other = stop.clone();
    std::thread::scope(|scope| {
        scope.spawn(|| other.stop());
        let started = Instant::now();
        assert!(stop.sleep(LONG).unwrap());
        assert!(started.elapsed() < LONG);
    });
    assert!(stop.sleep(Duration::ZERO).unwrap());
    assert!(other.sleep(Duration::ZERO).unwrap());
}

#[test]
fn a_record_or_a_stop_ends_a_wait() {
    let stop = Stop::new().unwrap();
    // An eventfd stands for a ring with a record.
    let ring = Stop::new().unwrap();
    std::thread::scope(|scope| {
        scope.spawn(|| ring.stop());
        wait(&stop, std::iter::once(ring.event.as_fd())).unwrap();
    });
    std::thread::scope(|scope| {
        scope.spawn(|| stop.stop());
        wait(&stop, std::iter::empty()).unwrap();
    });
}

/// What `pump` did for drains of the given sizes; the stop follows the last one.
fn pumped(drains: &[usize]) -> Vec<String> {
    let stop = Stop::new().unwrap();
    let steps = RefCell::new(Vec::new());
    let mut drains = drains.iter();
    let linger = || {
        steps.borrow_mut().push("linger".to_owned());
        Duration::ZERO
    };
    pump(
        &stop,
        &linger,
        &mut (),
        |()| {
            steps.borrow_mut().push("wait".to_owned());
            Ok(())
        },
        |()| {
            let count = *drains.next().unwrap();
            steps.borrow_mut().push(format!("drain {count}"));
            if drains.len() == 0 {
                stop.stop();
            }
            count
        },
    )
    .unwrap();
    steps.into_inner()
}

#[test]
fn a_reader_lingers_after_a_drain_and_waits_after_an_empty_one() {
    assert_eq!(
        pumped(&[3, 2, 0, 1]),
        [
            "drain 3", "linger", "drain 2", "linger", "drain 0", "wait", "drain 1", "linger"
        ]
    );
}

#[test]
fn a_reader_that_is_behind_neither_lingers_nor_waits() {
    assert_eq!(
        pumped(&[DRAIN_LIMIT, DRAIN_LIMIT, 0]),
        ["drain 1024", "drain 1024", "drain 0", "wait"]
    );
}

#[test]
fn a_stopped_reader_drains_nothing() {
    let stop = Stop::new().unwrap();
    stop.stop();
    let wait = |(): &()| panic!("waited");
    pump(&stop, &|| LONG, &mut (), wait, |()| panic!("drained")).unwrap();
}

#[test]
fn a_wrapped_sample_is_joined() {
    let mut joined = vec![9; 8];
    assert_eq!(whole(b"abc", b"", &mut joined), b"abc");
    assert_eq!(whole(b"abc", b"de", &mut joined), b"abcde");
    assert_eq!(whole(b"f", b"g", &mut joined), b"fg");
}

#[test]
fn a_cpu_that_went_offline_is_left_out_and_nothing_else_is() {
    let failed = |errno: Errno| {
        let io_error = io::Error::from_raw_os_error(errno.raw_os_error());
        unless_offline::<()>(Err(PerfBufferError::OpenError { io_error }))
    };
    assert!(matches!(failed(Errno::NODEV), Ok(None)));
    assert!(failed(Errno::ACCESS).is_err());
    assert!(matches!(unless_offline(Ok(7)), Ok(Some(7))));
}

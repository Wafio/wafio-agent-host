use super::*;
use crate::test_support::pipeline;

#[test]
fn a_ring_thread_waits_only_when_no_chain_can_deny() {
    let cases = [
        (false, false, LINGER),
        (true, false, LINGER),
        (false, true, LINGER),
        (true, true, Duration::ZERO),
    ];
    for (chains, enforcer, wait) in cases {
        assert_eq!(ring_wait(chains, enforcer), wait, "{chains} {enforcer}");
    }
}

#[tokio::test]
async fn a_ring_that_cannot_be_read_stops_the_status_from_saying_that_tracing_runs() {
    let (pipeline, _background) = pipeline();
    let running = || pipeline.running.load(Ordering::Relaxed);
    pipeline.running.store(true, Ordering::Relaxed);
    read_ring("trace-ring", &pipeline, || Ok::<_, &str>(()));
    assert!(running());
    read_ring("trace-ring", &pipeline, || Err("gone"));
    assert!(!running());
}

#[test]
fn a_thread_that_ended_by_itself_marks_the_readers_as_failed() {
    let (release, released) = mpsc::channel::<()>();
    let thread = thread::spawn(move || {
        let _ = released.recv();
    });
    let (jobs_stop, _jobs) = mpsc::channel();
    let readers = Readers {
        stop: Stop::new().expect("a stop signal"),
        jobs_stop,
        threads: vec![("trace-ring", thread)],
        links: TraceLinks::default(),
    };
    assert!(!readers.failed());
    drop(release);
    let patience = std::time::Instant::now() + Duration::from_secs(10);
    while !readers.failed() {
        assert!(std::time::Instant::now() < patience, "still running");
        thread::yield_now();
    }
}

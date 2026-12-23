use std::{
    sync::{Arc, mpsc},
    thread,
    time::{Duration, Instant},
};

use wafio_host_bpf::{PerCpu, fake::FakeMap};

use super::*;
use crate::{
    RecentQuery,
    pipeline::lock,
    test_support::{parts, pipeline_of},
};

#[tokio::test]
async fn a_loss_is_reported_by_the_periodic_check() {
    let (mut parts, _background) = parts();
    let dropped = FakeMap::<u32, PerCpu<u64>>::array(32);
    parts.maps.dropped = dropped.boxed();
    let pipeline = Arc::new(pipeline_of(parts));
    let (stop, stopped) = mpsc::channel();
    let jobs = thread::spawn({
        let pipeline = Arc::clone(&pipeline);
        move || run(&pipeline, "boot", &stopped, Duration::from_millis(1))
    });
    let patience = Instant::now() + Duration::from_secs(10);
    let mut slots = dropped.boxed();
    let mut lost = 0;
    // The count goes on rising: the baseline may be taken after the first rise.
    while lock(&pipeline.recent)
        .page(&RecentQuery::default())
        .records
        .is_empty()
    {
        assert!(Instant::now() < patience, "no report");
        lost += 1;
        slots.insert(&0, &PerCpu(vec![lost])).expect("a slot");
        thread::sleep(Duration::from_millis(60));
    }
    drop(stop);
    jobs.join().expect("the jobs end");
}

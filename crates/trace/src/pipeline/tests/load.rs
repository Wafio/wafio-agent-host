//! What one event costs a reader, and a burst against a model of the shared ring and of what the kernel sheds.
//! For the cost on a host: `cargo test --release -p wafio-host-trace ring_burst -- --nocapture`.

use std::time::{Duration, Instant};

use wafio_host_model::trace::{EnforcementPolicy, EventKind};

use crate::{
    pipeline::Pipeline,
    test_support::{Record, decoder, filter, pipeline},
};

const EVENTS: u32 = 20_000;
/// 16 MiB of records, each with its header.
const RING_RECORDS: u64 = (16 << 20) / (1440 + 8);

/// The time one record takes, of 7 reads of a shared file to 3 of an upload.
fn cost(pipeline: &Pipeline) -> Duration {
    let decoder = decoder();
    let open = |file: &str| {
        let mut record = Record::new(EventKind::OPENAT);
        record.comm(b"packagekitd").filename(file.as_bytes());
        record.bytes().to_vec()
    };
    let shared = open("/usr/share/locale/en_US/LC_MESSAGES/libc.mo");
    let upload = open("/tmp/upload/x.php");
    let mut out = Vec::new();
    let start = Instant::now();
    for index in 0..EVENTS {
        if index % 2000 == 0 {
            pipeline.drain(1000, &mut out);
            out.clear();
        }
        let record = if index % 10 < 7 { &shared } else { &upload };
        pipeline.ingest(&decoder, record);
    }
    start.elapsed() / EVENTS
}

#[derive(Debug, Default)]
struct Load {
    produced: u64,
    delivered: u64,
    dropped: u64,
    dropped_medium_up: u64,
    shed: u64,
}

/// Severity (0 is info, 2 medium) and whether the kind is file or network noise, in the mix of a small server.
fn mix(index: u64) -> (u32, bool) {
    match index % 100 {
        0..70 => (0, true),
        70..84 => (0, false),
        84..89 => (1, true),
        of_hundred @ 89..99 => (2, of_hundred % 2 == 0),
        _ => (3, true),
    }
}

/// `rate` events a second for `burst`, then 2 s of quiet, with a reader that has `share` of a CPU.
fn simulate(rate: f64, burst: Duration, cost: Duration, share: f64, shed: bool) -> Load {
    let tick = 0.001;
    let read_per_tick = share * tick / cost.as_secs_f64().max(1e-9);
    let mut load = Load::default();
    let (mut used, mut read, mut made) = (0_u64, 0.0_f64, 0.0_f64);
    let burst_ticks = burst.as_millis();
    for now in 0..burst_ticks + 2000 {
        if now < burst_ticks {
            made += rate * tick;
        }
        while made >= 1.0 {
            made -= 1.0;
            let (severity, noise) = mix(load.produced);
            load.produced += 1;
            let low = severity < 2;
            let filled = used * 8 >= RING_RECORDS * if noise { 6 } else { 7 };
            if shed && low && filled {
                load.shed += 1;
            } else if used >= RING_RECORDS {
                load.dropped += 1;
                load.dropped_medium_up += u64::from(!low);
            } else {
                used += 1;
            }
        }
        read += read_per_tick;
        while read >= 1.0 && used > 0 {
            read -= 1.0;
            used -= 1;
            load.delivered += 1;
        }
        if used == 0 {
            read = read.min(1.0);
        }
    }
    load.delivered += used;
    load
}

#[tokio::test]
async fn ring_burst_is_accounted_for_and_shedding_costs_no_medium_event() {
    let (pipeline, _background) = pipeline();
    let watched: EnforcementPolicy = serde_json::from_value(serde_json::json!({
        "id": 1, "name": "shadow", "enabled": true, "action": "alert",
        "event_types": ["openat"], "match_filename": "/etc/shadow",
    }))
    .expect("a policy");
    pipeline
        .enforcer
        .replace_policies(vec![watched])
        .expect("the policy");
    let plain = cost(&pipeline);
    pipeline.forward.set(filter());
    let filtered = cost(&pipeline);
    println!("{plain:?} an event without a filter, {filtered:?} with one");

    let (rate, burst, share) = (8000.0, Duration::from_secs(10), 0.4);
    let off = simulate(rate, burst, plain, share, false);
    let on = simulate(rate, burst, plain, share, true);
    println!("without shedding {off:?}\nwith shedding {on:?}");
    assert!(on.dropped_medium_up <= off.dropped_medium_up);
    assert_eq!(on.produced, on.delivered + on.dropped + on.shed);
    assert_eq!(off.produced, off.delivered + off.dropped);

    let flood = simulate(
        30_000.0,
        Duration::from_secs(5),
        Duration::from_micros(75),
        0.4,
        true,
    );
    assert_eq!(flood.dropped_medium_up, 0, "{flood:?}");
    assert!(flood.shed > 0, "{flood:?}");
}

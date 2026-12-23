use std::sync::Arc;

use wafio_host_bpf::{
    PerCpu, abi,
    fake::{FakeMap, trace_maps},
};
use wafio_host_enforce::{EnforceSettings, Enforcer, LsmState};
use wafio_host_model::trace::EventKind;

use super::*;
use crate::test_support::{NoSignals, Record, decoder, kill_chains, parts};

fn without_rings(parts: Parts) -> TraceRuntime {
    TraceRuntime::without_rings(
        parts.maps,
        parts.enforcer,
        parts.protect,
        parts.containers,
        parts.settings,
    )
}

#[tokio::test]
async fn the_status_says_no_enforcement_for_an_object_that_takes_no_rule() {
    let (mut parts, _background) = parts();
    let mut maps = trace_maps().enforce;
    maps.rules = FakeMap::new(0).boxed();
    let settings = EnforceSettings {
        agent_pid: parts.settings.agent_pid,
        lsm: LsmState::Off,
        priority_ring: false,
    };
    let protect = parts.protect.clone();
    parts.enforcer = Enforcer::new(maps, None, protect, Arc::new(NoSignals), settings);
    assert!(!without_rings(parts).status().enforcement);
}

#[test]
fn the_start_config_is_written_before_any_thread_runs() {
    let mut maps = trace_maps().runtime;
    let kernel = FakeMap::<u32, abi::TraceConfig>::array(1);
    maps.config = kernel.boxed();
    TraceRuntime::prepare(&mut maps, 4242).expect("a write");
    let written = kernel.entries()[0].1;
    assert_eq!((written.enabled, written.agent_pid), (1, 4242));
    assert!(start_config(&mut maps, 4242).enabled);
}

#[test]
fn a_start_config_the_kernel_refuses_leaves_tracing_off() {
    let mut maps = trace_maps().runtime;
    let kernel = FakeMap::<u32, abi::TraceConfig>::array(1);
    kernel.fail_after(0);
    maps.config = kernel.boxed();
    assert!(TraceRuntime::prepare(&mut maps, 4242).is_err());
    assert!(!start_config(&mut maps, 4242).enabled);
}

#[tokio::test]
async fn a_new_config_is_checked_written_and_read_back() {
    let (mut parts, _background) = parts();
    let kernel = FakeMap::<u32, abi::TraceConfig>::array(1);
    parts.maps.config = kernel.clone().boxed();
    let runtime = without_rings(parts);
    assert!(runtime.config().enabled);
    let mut wanted = TraceConfig {
        enabled: true,
        min_severity: "Medium".into(),
        event_types: vec!["execve".into()],
        ..TraceConfig::default()
    };
    runtime.set_config(wanted.clone()).expect("a good config");
    assert_eq!(kernel.entries()[0].1.event_mask_lo, 1);
    assert_eq!(runtime.config().min_severity, "medium");
    wanted.min_severity = "loud".into();
    assert!(matches!(
        runtime.set_config(wanted),
        Err(ConfigError::Invalid(_))
    ));
    assert_eq!(kernel.entries()[0].1.min_severity, 2);
}

#[tokio::test]
async fn the_status_and_the_statistics_read_the_counters_of_the_kernel() {
    let (mut parts, _background) = parts();
    let counters = |slots: &[(u32, u64)]| {
        let map = FakeMap::<u32, PerCpu<u64>>::array(32);
        for &(slot, count) in slots {
            map.clone()
                .boxed()
                .insert(&slot, &PerCpu(vec![count, 1]))
                .expect("a slot");
        }
        map.boxed()
    };
    parts.maps.dropped = counters(&[(0, 4), (EventKind::OPENAT, 9)]);
    parts.maps.shed = Some(counters(&[(EventKind::CONNECT, 6)]));
    parts.maps.priority_stats = Some(counters(&[(0, 10), (1, 2), (2, 1)]));
    parts.maps.open_stats = Some(counters(&[(0, 20), (1, 1), (4, 1)]));
    let runtime = without_rings(parts);
    runtime
        .inner
        .ingest(&decoder(), Record::new(EventKind::EXECVE).bytes());
    runtime.set_kill_chains(kill_chains());
    runtime.note_delivery_loss(ClassCounts {
        significant: 1,
        watched: 2,
        noise: 3,
    });

    let status = runtime.status();
    assert!(status.running);
    assert_eq!(
        (
            status.events_total,
            status.events_dropped,
            status.queue_depth
        ),
        (1, 0, 1)
    );
    assert_eq!(
        (status.kernel_events_dropped, status.kernel_events_shed),
        (5, 7)
    );
    assert_eq!(
        (
            status.priority_events_routed,
            status.priority_events_full,
            status.priority_events_lost
        ),
        (11, 3, 2)
    );
    // Slots that nothing wrote count 0 here.
    assert_eq!(
        (status.open_result_known, status.open_result_unknown),
        (21, 4)
    );
    assert_eq!(
        (
            status.delivery_lost_significant,
            status.delivery_lost_watched,
            status.delivery_lost_noise
        ),
        (1, 2, 3)
    );
    assert_eq!(
        (status.correlation_rules, status.loss_window_sec),
        (1, 3600)
    );
    assert_eq!(
        (
            status.expected_probes,
            status.probes,
            status.ringbuf_size_mb
        ),
        (2, 1, 16)
    );
    assert_eq!(
        status.forward_filter,
        Some(wafio_host_trace_rules::FilterState::Off)
    );
    assert_eq!(status.last_loss_at, "");

    let stats = runtime.stats();
    assert_eq!(stats.kernel_events_dropped, 5);
    assert_eq!(stats.events_shed, [("connect", 7)].into());
    assert_eq!(stats.event_counts, [("openat", 10)].into());
    assert_eq!(stats.by_severity, [("info", 1)].into());
    assert_eq!(stats.by_category, [("process".to_owned(), 1)].into());
    assert_eq!(
        (stats.total_events, stats.buffer_used, stats.buffer_total),
        (1, 1, 16 << 20)
    );
    assert!(!runtime.urgent());
    assert_eq!(runtime.queued(), 1);
}

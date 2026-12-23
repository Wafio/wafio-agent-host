//! Puts the status and the statistics of the pipeline together.

use std::{collections::BTreeMap, sync::atomic::Ordering, time::SystemTime};

use wafio_host_bpf::{RuntimeMaps, abi};
use wafio_host_model::{
    Timestamp,
    trace::{TraceEvent, event_kind},
};

use crate::{
    RecentQuery, TraceStats, TraceStatus,
    counters::{self, sum},
    loss::{self, ByKind},
    map_usage::ring_bytes,
    pipeline::{Pipeline, lock},
};

/// By event name, without the kinds that counted nothing.
fn by_name(counts: &ByKind) -> BTreeMap<&'static str, u64> {
    (0..)
        .zip(counts)
        .filter(|&(_, &count)| count > 0)
        .filter_map(|(id, &count)| Some((event_kind(id)?.name, count)))
        .collect()
}

fn uptime_ms(pipeline: &Pipeline) -> i64 {
    i64::try_from(pipeline.started.elapsed().as_millis()).unwrap_or(i64::MAX)
}

fn open_counts(maps: &RuntimeMaps) -> (u64, u64) {
    let Some(stats) = maps.open_stats.as_deref() else {
        return (0, 0);
    };
    let unknown = [
        abi::OPEN_NO_FULL,
        abi::OPEN_NO_NEXT,
        abi::OPEN_NO_EXIT,
        abi::OPEN_NO_RESTART,
    ];
    let unknown = unknown.into_iter().map(|slot| sum(stats, slot));
    (
        sum(stats, abi::OPEN_RESULT),
        unknown.fold(0, u64::saturating_add),
    )
}

pub(crate) fn status(pipeline: &Pipeline) -> TraceStatus {
    let attach = &pipeline.settings.attach;
    let enforce = pipeline.enforcer.status();
    let forward = pipeline.forward.state();
    let now = Timestamp::from(SystemTime::now());
    let (recent, last_loss) = lock(&pipeline.history).recent(now);
    let (queued, queue_lost) = {
        let queue = lock(&pipeline.queue);
        (queue.len(), queue.lost())
    };
    let delivery_lost = *lock(&pipeline.delivery_lost);
    let running = pipeline.running.load(Ordering::Relaxed);
    let maps = lock(&pipeline.maps);
    let ring = counters::ring_loss(&maps);
    let routed = maps.priority_stats.as_deref();
    let (open_result_known, open_result_unknown) = open_counts(&maps);
    let shed = counters::shed(&maps).into_iter();
    let map_sizing = running
        .then(|| lock(&pipeline.map_usage).sizing(&maps, &pipeline.settings.sizes))
        .flatten();
    TraceStatus {
        enforcement_dropped: enforce.log_dropped,
        termination_mode: enforce.termination_mode,
        userspace_kill_supported: enforce.can_kill,
        expected_probes: attach.expected,
        missing_probes: attach.missing.clone(),
        kernel_events_dropped: ring.dropped,
        queue_dropped: queue_lost.total(),
        queue_depth: queued,
        queue_dropped_noise: queue_lost.noise,
        queue_dropped_watched: queue_lost.watched,
        queue_dropped_significant: queue_lost.significant,
        delivery_lost_noise: delivery_lost.noise,
        delivery_lost_watched: delivery_lost.watched,
        delivery_lost_significant: delivery_lost.significant,
        loss_window_sec: u32::try_from(loss::WINDOW.as_secs()).unwrap_or(u32::MAX),
        recent_lost_noise: recent.noise,
        recent_lost_watched: recent.watched,
        recent_lost_significant: recent.significant,
        last_loss_at: last_loss.map_or_else(String::new, to_seconds),
        running,
        probes: attach.attached.len(),
        probe_names: attach.attached.clone(),
        events_total: pipeline.decoded.load(Ordering::Relaxed),
        events_dropped: pipeline.undecodable.load(Ordering::Relaxed),
        uptime_ms: if running { uptime_ms(pipeline) } else { 0 },
        ringbuf_size_mb: ring_bytes(&pipeline.settings.sizes) >> 20,
        // The enforcer does not say whether the kernel takes rules; every object of a running agent does.
        enforcement: running,
        policies_total: enforce.policies,
        lsm_state: enforce.lsm,
        lsm_policies: enforce.lsm_policies.len(),
        lsm_denied: enforce.lsm_denied,
        lsm_denied_killed: enforce.lsm_denied_killed,
        lsm_policy_ids: enforce.lsm_policies,
        lsm_denied_armed: enforce.lsm_denied_armed,
        correlation_rules: pipeline.chains.len(),
        correlation_kills: enforce.chain_kills,
        correlation_arms: enforce.chain_arms,
        map_sizing,
        protected_kernel_set: pipeline.protect.has_kernel_set(),
        protected_tgids: pipeline.protect.kernel_entries(),
        protected_fork_refused: pipeline.protect.refused_forks(),
        priority_ring: pipeline.arranged.priority_ring,
        priority_events_routed: routed.map_or(0, |map| sum(map, abi::PRIORITY_ROUTED)),
        priority_events_full: ring.priority_full,
        priority_events_lost: ring.priority_lost,
        kernel_events_shed: shed.fold(0, u64::saturating_add),
        forward_filter: Some(forward.state),
        forward_filter_digest: forward.digest,
        forward_filtered_suppressed: forward.suppressed,
        forward_filtered_unstored: forward.unstored,
        kprobe_probes: attach.kprobes.clone(),
        open_result: pipeline.arranged.open_results,
        open_result_known,
        open_result_unknown,
    }
}

/// RFC 3339 without a fraction.
fn to_seconds(at: Timestamp) -> String {
    let nanos = at.unix_nanos();
    Timestamp::from_unix_nanos(nanos - nanos.rem_euclid(1_000_000_000)).to_string()
}

pub(crate) fn stats(pipeline: &Pipeline) -> TraceStats {
    let total_events = pipeline.decoded.load(Ordering::Relaxed);
    let buffer_total = u64::from(ring_bytes(&pipeline.settings.sizes));
    if !pipeline.running.load(Ordering::Relaxed) {
        return TraceStats {
            total_events,
            buffer_total,
            ..TraceStats::default()
        };
    }
    let everything = RecentQuery::default();
    let recent = lock(&pipeline.recent).page(&everything).records;
    let mut by_severity = BTreeMap::new();
    let mut by_category = BTreeMap::new();
    for event in &recent {
        count(event, &mut by_severity, &mut by_category);
    }
    let maps = lock(&pipeline.maps);
    TraceStats {
        kernel_events_dropped: sum(maps.dropped.as_ref(), 0),
        events_shed: by_name(&counters::shed(&maps)),
        total_events,
        // Slot 0 counts what the ring refused; the others what was submitted, by kind.
        event_counts: by_name(&counters::by_kind(maps.dropped.as_ref())),
        by_severity,
        by_category,
        buffer_used: recent.len() as u64,
        buffer_total,
        uptime_ms: uptime_ms(pipeline),
    }
}

fn count(
    event: &TraceEvent,
    by_severity: &mut BTreeMap<&'static str, u64>,
    by_category: &mut BTreeMap<String, u64>,
) {
    *by_severity.entry(event.severity.name()).or_default() += 1;
    for category in event.category.to_string().split(',') {
        match by_category.get_mut(category) {
            Some(counted) => *counted += 1,
            None => {
                by_category.insert(category.to_owned(), 1);
            }
        }
    }
}

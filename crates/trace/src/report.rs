//! Puts the status and the statistics of the pipeline together.

use std::{
    collections::{BTreeMap, HashMap},
    sync::{Arc, atomic::Ordering},
    time::SystemTime,
};

use wafio_host_bpf::{
    DemandReport, RuntimeMaps, TraceAttachReport, TraceDemand, TraceProgram, abi,
};
use wafio_host_model::{
    Timestamp,
    trace::{Category, TraceEvent, event_kind},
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
    let count = |slot| sum(stats, slot).unwrap_or(0);
    let unknown = unknown.into_iter().map(count);
    (
        count(abi::OPEN_RESULT),
        unknown.fold(0, u64::saturating_add),
    )
}

/// The names of the probes that run, and of those that should with the reason they do not: those of the start and
/// those on demand.
fn probes(
    attach: &TraceAttachReport,
    demand: DemandReport,
) -> (Vec<String>, BTreeMap<String, String>) {
    let (mut names, mut missing) = (attach.attached.clone(), attach.missing.clone());
    names.extend(demand.attached);
    missing.extend(demand.missing);
    (names, missing)
}

pub(crate) fn status(pipeline: &Pipeline) -> TraceStatus {
    let attach = &pipeline.settings.attach;
    let demand = pipeline.settings.demand.as_ref();
    let demand = demand.map(TraceDemand::report).unwrap_or_default();
    // A probe that nothing asks for is not expected.
    let expected_probes = attach.expected + demand.attached.len() + demand.missing.len();
    let (probe_names, missing_probes) = probes(attach, demand);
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
    let ring = counters::ring_loss(&maps).unwrap_or_default();
    let routed = maps.priority_stats.as_deref();
    let (open_result_known, open_result_unknown) = open_counts(&maps);
    let shed = counters::shed(&maps).unwrap_or_default().into_iter();
    let map_sizing = running
        .then(|| lock(&pipeline.map_usage).sizing(&maps, &pipeline.settings.sizes))
        .flatten();
    TraceStatus {
        enforcement_dropped: enforce.log_dropped,
        termination_mode: enforce.termination_mode,
        userspace_kill_supported: enforce.can_kill,
        expected_probes,
        missing_probes,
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
        probes: probe_names.len(),
        probe_names,
        events_total: pipeline.decoded.load(Ordering::Relaxed),
        events_dropped: pipeline.undecodable.load(Ordering::Relaxed),
        uptime_ms: if running { uptime_ms(pipeline) } else { 0 },
        ringbuf_size_mb: ring_bytes(&pipeline.settings.sizes) >> 20,
        enforcement: enforce.kernel_enforces,
        policies_total: enforce.policies,
        lsm_state: enforce.lsm,
        lsm_policies: enforce.lsm_policies.len(),
        lsm_denied: enforce.lsm_denied,
        lsm_denied_killed: enforce.lsm_denied_killed,
        lsm_policy_ids: enforce.lsm_policies,
        lsm_candidate_ids: enforce.lsm_candidates,
        lsm_host_off: enforce.lsm_host_off,
        lsm_denied_armed: enforce.lsm_denied_armed,
        lsm_unsure: enforce.lsm_unsure,
        correlation_rules: pipeline.chains.len(),
        correlation_kills: enforce.chain_kills,
        correlation_arms: enforce.chain_arms,
        map_sizing,
        protected_kernel_set: pipeline.protect.has_kernel_set(),
        protected_tgids: pipeline.protect.kernel_entries(),
        protected_fork_refused: pipeline.protect.refused_forks(),
        priority_ring: pipeline.arranged.priority_ring,
        priority_events_routed: routed
            .and_then(|map| sum(map, abi::PRIORITY_ROUTED))
            .unwrap_or(0),
        priority_events_full: ring.priority_full,
        priority_events_lost: ring.priority_lost,
        kernel_events_shed: shed.fold(0, u64::saturating_add),
        kernel_runs_skipped: TraceProgram::skipped_runs(),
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
    let (by_severity, by_category) = tally(&recent);
    let maps = lock(&pipeline.maps);
    let submitted = counters::by_kind(maps.dropped.as_ref());
    TraceStats {
        kernel_events_dropped: sum(maps.dropped.as_ref(), 0).unwrap_or(0),
        events_shed: by_name(&counters::shed(&maps).unwrap_or_default()),
        total_events,
        // Slot 0 counts what the ring refused; the others what was submitted, by kind.
        event_counts: by_name(&submitted.unwrap_or_default()),
        by_severity,
        by_category,
        buffer_used: recent.len() as u64,
        buffer_total,
        uptime_ms: uptime_ms(pipeline),
    }
}

type Tally = (BTreeMap<&'static str, u64>, BTreeMap<String, u64>);

/// By severity and by category. A name is built for each set of categories, not for each event: the ring thread shares
/// the heap.
fn tally(events: &[Arc<TraceEvent>]) -> Tally {
    let mut by_severity = BTreeMap::new();
    let mut sets = HashMap::<Category, u64>::new();
    for event in events {
        *by_severity.entry(event.severity.name()).or_default() += 1;
        *sets.entry(event.category).or_default() += 1;
    }
    let mut by_category = BTreeMap::new();
    for (set, count) in sets {
        for name in set.to_string().split(',') {
            *by_category.entry(name.to_owned()).or_default() += count;
        }
    }
    (by_severity, by_category)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probes_on_demand_join_the_status() {
        let attach = TraceAttachReport {
            attached: vec!["sys_enter_openat".into()],
            missing: BTreeMap::from([("sys_enter_open".into(), "refused".into())]),
            ..TraceAttachReport::default()
        };
        let demand = DemandReport {
            attached: vec!["security_file_open".into()],
            missing: BTreeMap::from([("security_socket_accept".into(), "still".into())]),
        };
        let (names, missing) = probes(&attach, demand);
        assert_eq!(names, ["sys_enter_openat", "security_file_open"]);
        assert_eq!(
            missing.into_keys().collect::<Vec<_>>(),
            ["security_socket_accept", "sys_enter_open"]
        );
    }
}

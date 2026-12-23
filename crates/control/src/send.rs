//! The loops that send: events several times a second, status every few seconds, the heartbeat.
//! Every batch is retained before it is sent, so cancelling a loop mid-send loses nothing.

use std::{
    convert::Infallible,
    sync::{Arc, atomic::Ordering},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use ring::rand::{SecureRandom, SystemRandom};
use tokio::time::{Instant, MissedTickBehavior, interval, interval_at, sleep, timeout};
use wafio_host_proto::agent::v1::{Heartbeat, agent_message::Kind};
use wafio_host_trace_rules::StreamFilter;

use crate::{
    BatchCounts, FastBatch, SlowBatch,
    demand::SLOW_LIVE,
    retention::Retention,
    rule_stats::RuleStatsDelta,
    stream::Session,
    wire::{Payload, telemetry_ack},
};

/// Entries of each kind in one batch.
pub(crate) const BATCH_LIMIT: usize = 500;
/// 4 × 500 events every 250 ms is what a burst can reach.
pub(crate) const BATCHES_PER_TICK: usize = 4;
const TICK: Duration = Duration::from_millis(250);
/// One batch a second compresses about twice as well as four smaller ones.
pub(crate) const BATCH_INTERVAL: Duration = Duration::from_secs(1);
pub(crate) const HEARTBEAT: Duration = Duration::from_secs(30);
pub(crate) const FINAL_FLUSH: Duration = Duration::from_secs(3);
const RECEIPT_POLL: Duration = Duration::from_millis(50);

/// Whether a tick collects: after the interval, or at once for a backlog, something urgent or a full queue.
pub(crate) fn batch_due(
    now: Instant,
    last: Option<Instant>,
    backlog: bool,
    urgent: bool,
    full: bool,
) -> bool {
    backlog || urgent || full || last.is_none_or(|at| now - at >= BATCH_INTERVAL)
}

#[derive(Default)]
struct Cadence {
    metrics: Option<Instant>,
    batch: Option<Instant>,
    backlog: bool,
}

impl Session<'_> {
    pub(crate) async fn fast_loop(&self) -> Infallible {
        let mut tick = interval_at(Instant::now() + TICK, TICK);
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut cadence = Cadence::default();
        loop {
            tick.tick().await;
            self.fast_tick(&mut cadence).await;
        }
    }

    async fn fast_tick(&self, cadence: &mut Cadence) {
        self.flush().await;
        let now = Instant::now();
        let source = &self.agent.source;
        if !batch_due(
            now,
            cadence.batch,
            cadence.backlog,
            source.urgent(),
            source.full_batch_waiting(),
        ) {
            return;
        }
        // A burst sends several batches a tick, as long as receipts keep making room.
        for n in 0..BATCHES_PER_TICK {
            if !self.retention(|retention, _| retention.has_capacity()) {
                return;
            }
            cadence.batch = Some(now);
            let metrics = n == 0 && self.demand().metrics_due(Instant::now(), cadence.metrics);
            let mut batch = FastBatch::default();
            source.fill_fast(&mut batch, BATCH_LIMIT, metrics);
            if metrics {
                cadence.metrics = Some(Instant::now());
            }
            if !batch.has_content() {
                cadence.backlog = false;
                return;
            }
            cadence.backlog = batch.is_full(BATCH_LIMIT);
            self.retain(Payload::fast(&batch), batch.counts());
            self.flush().await;
            if !cadence.backlog {
                return;
            }
        }
    }

    /// At once on connect, then on the demand's cadence, and at once when kicked.
    pub(crate) async fn slow_loop(&self) -> Infallible {
        let mut rules = RuleStatsDelta::default();
        let mut tick = interval_at(Instant::now() + SLOW_LIVE, SLOW_LIVE);
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        self.send_slow(&mut rules).await;
        loop {
            tokio::select! {
                _ = tick.tick() => if !self.demand().slow_due(Instant::now()) {
                    continue;
                },
                () = self.kick.notified() => {}
            }
            self.send_slow(&mut rules).await;
        }
    }

    pub(crate) async fn send_slow(&self, rules: &mut RuleStatsDelta) {
        let now = Instant::now();
        let snapshots = self.demand().snapshots_due(now);
        let source = self.agent.source.clone();
        // Dumping the maps takes long enough to hold up the other loops.
        let filled = tokio::task::spawn_blocking(move || {
            let mut batch = SlowBatch::default();
            source.fill_slow(&mut batch, snapshots);
            batch
        });
        let Ok(mut batch) = filled.await else {
            tracing::warn!("status not collected");
            return;
        };
        if snapshots {
            self.demand().note_snapshots_sent(now);
        }
        let lists = rules.changed(std::mem::take(&mut batch.rule_stats), now);
        self.retain(
            Payload::slow(&batch, lists.as_ref()),
            BatchCounts::default(),
        );
        self.flush().await;
        self.demand().note_slow_sent(now);
    }

    /// At once, then every 30 s: the host facts change.
    pub(crate) async fn heartbeat_loop(&self) -> Infallible {
        let mut tick = interval(HEARTBEAT);
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            self.heartbeat(self.agent.report.host_info()).await;
        }
    }

    pub(crate) async fn heartbeat(&self, host_info_json: Vec<u8>) {
        let unix_time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| since.as_secs() as i64);
        let heartbeat = Heartbeat {
            unix_time,
            host_info_json,
            ..Heartbeat::default()
        };
        self.send(Kind::Heartbeat(heartbeat)).await;
    }

    /// Runs `f` on the retention, then reports what it lost outside the lock.
    pub(crate) fn retention<T>(&self, f: impl FnOnce(&mut Retention, Instant) -> T) -> T {
        let (out, lost) = {
            let mut state = self.agent.link.state();
            let out = f(&mut state.retention, Instant::now());
            (out, state.retention.take_lost())
        };
        if let Some(lost) = lost {
            self.agent.source.note_lost(&lost);
        }
        out
    }

    /// Encodes one batch and keeps it until its receipt.
    pub(crate) fn retain(&self, payload: Payload<'_>, counts: BatchCounts) {
        let id = batch_id();
        let mut payload = payload;
        payload.telemetry_delivery = self.agent.link.delivery();
        payload.telemetry_send_failures = self.agent.link.send_failures();
        let body = id.as_deref().and_then(|id| {
            payload.batch_id = id;
            serde_json::to_string(&payload).ok()
        });
        let (Some(id), Some(body)) = (&id, body) else {
            tracing::warn!("telemetry batch not encodable; discarded");
            self.agent.link.state().send_failures += 1;
            self.retention(|retention, _| retention.discard(counts));
            return;
        };
        let kept = self.retention(|retention, now| {
            retention.add(id.as_str().into(), Arc::from(body), counts, now)
        });
        if !kept {
            tracing::warn!(
                "telemetry retention full; discarded batch events={}",
                counts.events
            );
        }
    }

    /// Sends the next retained batch that is due; false: none was.
    pub(crate) async fn flush(&self) -> bool {
        let Some((_, body)) = self.retention(Retention::next_due) else {
            return false;
        };
        let gzip = self.demand().gzip();
        let (ack, padded) = telemetry_ack(&body, gzip);
        if padded {
            self.agent.link.state().padded_batches += 1;
        }
        if !self.send(Kind::Ack(ack)).await {
            self.agent.link.state().send_failures += 1;
            tracing::warn!("telemetry send failed; retained for retry");
        }
        true
    }

    /// The stop of an agent with an open stream: what is still queued goes out, and the
    /// receipts are awaited, so that a kill just before a restart is not lost.
    pub(crate) async fn finish(&self) {
        self.stopping.store(true, Ordering::Relaxed);
        self.agent.source.release_outcome_hold();
        // No decision runs after this, so the last report holds every hit it can.
        self.agent.sink.forward_filter(StreamFilter::Off);
        let started = Instant::now();
        if timeout(FINAL_FLUSH, self.last_batches()).await.is_ok() {
            tracing::info!(
                "stopping: last telemetry confirmed after {:?}",
                started.elapsed()
            );
        } else {
            let pending = self.retention(|retention, _| retention.pending());
            tracing::warn!(
                "stopping: {pending} telemetry batches unconfirmed after {FINAL_FLUSH:?}"
            );
        }
    }

    async fn last_batches(&self) {
        for _ in 0..BATCHES_PER_TICK {
            if !self.retention(|retention, _| retention.has_capacity()) {
                break;
            }
            let mut batch = FastBatch::default();
            self.agent.source.fill_fast(&mut batch, BATCH_LIMIT, false);
            if !batch.has_content() {
                break;
            }
            let full = batch.is_full(BATCH_LIMIT);
            self.retain(Payload::fast(&batch), batch.counts());
            self.flush().await;
            if !full {
                break;
            }
        }
        loop {
            while self.flush().await {}
            if self.retention(|retention, _| retention.pending()) == 0 {
                return;
            }
            sleep(RECEIPT_POLL).await;
        }
    }
}

/// Random, so the control plane can tell a batch it already has; `None` without random bytes.
fn batch_id() -> Option<String> {
    let mut bytes = [0; 16];
    SystemRandom::new().fill(&mut bytes).ok()?;
    Some(format!("{:032x}", u128::from_be_bytes(bytes)))
}

//! The loops that send: events several times a second, status every few seconds, the heartbeat.
//! Every batch is retained before it is sent, so cancelling a loop mid-send loses nothing.

use std::{
    convert::Infallible,
    sync::{Arc, atomic::Ordering},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use ring::rand::{SecureRandom, SystemRandom};
use tokio::time::{Instant, MissedTickBehavior, interval, interval_at, sleep, timeout, timeout_at};
use wafio_host_proto::agent::v1::{AgentMessage, Heartbeat, agent_message::Kind};
use wafio_host_trace_rules::StreamFilter;

use crate::{
    BatchCounts, FastBatch, SlowBatch,
    demand::SLOW_LIVE,
    interfaces::off_task,
    retention::Retention,
    rule_stats::RuleStatsDelta,
    stream::Session,
    wire::{Payload, telemetry_ack},
};

/// Entries of each kind in one batch.
pub(crate) const BATCH_LIMIT: usize = 500;
/// 4 × 500 events every 250 ms is what a burst can reach.
pub(crate) const BATCHES_PER_TICK: usize = 4;
/// The control plane refuses a message over 8 MiB, plain or inflated.
pub(crate) const MAX_BODY_BYTES: usize = 4 << 20;
/// A batch with more long text is cut before it is encoded: a byte of text can be six of JSON.
const MAX_TEXT_BYTES: usize = MAX_BODY_BYTES / 6;
/// How long a stop waits for the sink to take the filter off, out of `FINAL_FLUSH`.
pub(crate) const FILTER_OFF: Duration = Duration::from_millis(500);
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
        self.encode_deferred();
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
            // What is left of an earlier drain goes before anything new is taken.
            if !self.encode_deferred()
                || !self
                    .agent
                    .retention(|retention, _| retention.has_capacity())
            {
                return;
            }
            cadence.batch = Some(now);
            let metrics = n == 0 && self.demand().metrics_due(Instant::now(), cadence.metrics);
            let mut batch = FastBatch::default();
            source.fill_fast(&mut batch, BATCH_LIMIT, metrics);
            batch.cut_long_strings();
            if metrics {
                cadence.metrics = Some(Instant::now());
            }
            if !batch.has_content() {
                cadence.backlog = false;
                return;
            }
            cadence.backlog = batch.is_full(BATCH_LIMIT);
            self.retain_fast(batch);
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
            tracing::warn!("[ebpf-grpc] status not collected");
            return;
        };
        if snapshots {
            self.demand().note_snapshots_sent(now);
        }
        let lists = rules.changed(std::mem::take(&mut batch.rule_stats), now);
        self.retain(Payload::slow(&batch, lists.as_ref()));
        self.flush().await;
        self.demand().note_slow_sent(now);
    }

    /// At once, then every 30 s: the host facts change.
    pub(crate) async fn heartbeat_loop(&self) -> Infallible {
        let mut tick = interval(HEARTBEAT);
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            let info = off_task(&self.agent.report, |report| report.host_info()).await;
            self.heartbeat(info.unwrap_or_default()).await;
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

    /// Keeps the status until its receipt. Its lists are capped, so it fits one message.
    pub(crate) fn retain(&self, payload: Payload<'_>) {
        let counts = BatchCounts::default();
        match self.encode(payload) {
            Some((id, body)) => self.keep(id, body, counts),
            None => self.unencodable(counts),
        }
    }

    /// Keeps the events of one drain until their receipt, as far as the retention has room.
    pub(crate) fn retain_fast(&self, batch: FastBatch) {
        self.agent.link.state().deferred.push_back(batch);
        self.encode_deferred();
    }

    /// Encodes the waiting events while the retention has room, in several batches when one would be too long for the
    /// control plane. True: none is left.
    pub(crate) fn encode_deferred(&self) -> bool {
        loop {
            let mut part = {
                let mut state = self.agent.link.state();
                if !state.deferred.is_empty() && !state.retention.has_capacity() {
                    return false;
                }
                let Some(part) = state.deferred.pop_front() else {
                    return true;
                };
                part
            };
            if part.text_bytes() > MAX_TEXT_BYTES
                && let Some(rest) = part.split()
            {
                self.defer_first(part, rest);
                continue;
            }
            let encoded = self.encode(Payload::fast(&part));
            let long = encoded
                .as_ref()
                .is_some_and(|(_, body)| body.len() > MAX_BODY_BYTES);
            if long && let Some(rest) = part.split() {
                self.defer_first(part, rest);
                continue;
            }
            match encoded {
                Some((id, body)) => self.keep(id, body, part.counts()),
                None => self.unencodable(part.counts()),
            }
        }
    }

    /// Puts the halves of a cut batch back, in front of what waits.
    fn defer_first(&self, first: FastBatch, rest: FastBatch) {
        let mut state = self.agent.link.state();
        state.deferred.push_front(rest);
        state.deferred.push_front(first);
    }

    /// The batch under a fresh id, as id and body.
    fn encode(&self, payload: Payload<'_>) -> Option<(Arc<str>, Arc<str>)> {
        let id = batch_id()?;
        let mut payload = payload;
        payload.batch_id = &id;
        payload.telemetry_delivery = self.agent.link.delivery();
        payload.telemetry_send_failures = self.agent.link.send_failures();
        let body = serde_json::to_string(&payload).ok()?;
        Some((id.as_str().into(), body.into()))
    }

    /// Without room the batch is lost, and counted.
    fn keep(&self, id: Arc<str>, body: Arc<str>, counts: BatchCounts) {
        if !self
            .agent
            .retention(|retention, now| retention.add(id, body, counts, now))
        {
            tracing::warn!(
                "[ebpf-grpc] telemetry retention full; discarded batch events={}",
                counts.events
            );
        }
    }

    fn unencodable(&self, counts: BatchCounts) {
        tracing::warn!("[ebpf-grpc] telemetry batch not encodable; discarded");
        self.agent.link.state().send_failures += 1;
        self.agent
            .retention(|retention, _| retention.discard(counts));
    }

    /// Sends the next retained batch that is due; false: none was.
    pub(crate) async fn flush(&self) -> bool {
        // Room first: a wait for it must not count towards the resend of the batch.
        let room = self.outbound.reserve().await;
        let Some((_, body)) = self.agent.retention(Retention::next_due) else {
            return false;
        };
        let gzip = self.demand().gzip();
        let (ack, padded) = telemetry_ack(&body, gzip);
        if padded {
            self.agent.link.state().padded_batches += 1;
        }
        match room {
            Ok(room) => room.send(AgentMessage {
                kind: Some(Kind::Ack(ack)),
            }),
            Err(_) => {
                self.agent.link.state().send_failures += 1;
                tracing::warn!(
                    "[ebpf-grpc] telemetry send failed; retained for bounded retry: the stream is closed"
                );
            }
        }
        true
    }

    /// The stop of an agent with an open stream: what is still queued goes out, and the
    /// receipts are awaited, so that a kill just before a restart is not lost.
    pub(crate) async fn finish(&self) {
        self.stopping.store(true, Ordering::Relaxed);
        self.agent.source.release_outcome_hold();
        let started = Instant::now();
        // No decision runs after this, so the last report holds every hit it can. A busy sink must not cost the last batch.
        let _ = timeout(FILTER_OFF, self.agent.set_filter(StreamFilter::Off)).await;
        if timeout_at(started + FINAL_FLUSH, self.last_batches())
            .await
            .is_ok()
        {
            tracing::info!(
                "[ebpf-grpc] stopping: last telemetry confirmed after {:?}",
                Duration::from_millis(started.elapsed().as_millis() as u64)
            );
        } else {
            let pending = self.pending();
            tracing::warn!(
                "[ebpf-grpc] stopping: {pending} telemetry batches unconfirmed after {FINAL_FLUSH:?}"
            );
        }
    }

    async fn last_batches(&self) {
        for _ in 0..BATCHES_PER_TICK {
            if !self.encode_deferred()
                || !self
                    .agent
                    .retention(|retention, _| retention.has_capacity())
            {
                break;
            }
            let mut batch = FastBatch::default();
            self.agent.source.fill_fast(&mut batch, BATCH_LIMIT, false);
            batch.cut_long_strings();
            if !batch.has_content() {
                break;
            }
            let full = batch.is_full(BATCH_LIMIT);
            self.retain_fast(batch);
            self.flush().await;
            if !full {
                break;
            }
        }
        loop {
            // Receipts make room for what still waits to be encoded.
            self.encode_deferred();
            while self.flush().await {}
            if self.pending() == 0 {
                return;
            }
            sleep(RECEIPT_POLL).await;
        }
    }

    /// Batches without a receipt, and drains not yet encoded.
    fn pending(&self) -> usize {
        let state = self.agent.link.state();
        state.retention.pending() + state.deferred.len()
    }
}

/// Random, so the control plane can tell a batch it already has; `None` without random bytes.
fn batch_id() -> Option<String> {
    let mut bytes = [0; 16];
    SystemRandom::new().fill(&mut bytes).ok()?;
    Some(format!("{:032x}", u128::from_be_bytes(bytes)))
}

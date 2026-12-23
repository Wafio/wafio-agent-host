//! Batches kept until the control plane confirms them, within a count, a size and an age.

use std::{collections::VecDeque, sync::Arc, time::Duration};

use tokio::time::Instant;

use crate::{BatchCounts, DeliveryStats};

#[derive(Clone, Copy, Debug)]
pub(crate) struct Limits {
    pub max_batches: usize,
    pub max_bytes: usize,
    pub ttl: Duration,
}

pub(crate) const LIMITS: Limits = Limits {
    max_batches: 64,
    max_bytes: 16 << 20,
    ttl: Duration::from_secs(60),
};
/// No batch is collected with less room than this left.
const RESERVE_BYTES: usize = 1 << 20;
const RESEND_AFTER: Duration = Duration::from_secs(2);

#[derive(Debug)]
struct Held {
    id: Arc<str>,
    body: Arc<str>,
    counts: BatchCounts,
    created: Instant,
    sent: Option<Instant>,
}

#[derive(Debug)]
pub(crate) struct Retention {
    limits: Limits,
    batches: VecDeque<Held>,
    stats: DeliveryStats,
    lost: Option<BatchCounts>,
}

impl Default for Retention {
    fn default() -> Self {
        Self::new(LIMITS)
    }
}

impl Retention {
    pub(crate) fn new(limits: Limits) -> Self {
        Self {
            limits,
            batches: VecDeque::new(),
            stats: DeliveryStats::default(),
            lost: None,
        }
    }

    /// Whether to collect another batch.
    pub(crate) fn has_capacity(&self) -> bool {
        self.batches.len() < self.limits.max_batches
            && self.stats.pending_bytes < self.limits.max_bytes.saturating_sub(RESERVE_BYTES)
    }

    /// False: there was no room and the batch is lost.
    /// A batch collected while there was capacity is kept at any size: its events left their queues.
    pub(crate) fn add(
        &mut self,
        id: Arc<str>,
        body: Arc<str>,
        counts: BatchCounts,
        now: Instant,
    ) -> bool {
        self.expire(now);
        let fits = self.stats.pending_bytes.saturating_add(body.len()) <= self.limits.max_bytes;
        if self.batches.len() >= self.limits.max_batches || !(fits || self.has_capacity()) {
            self.discard(counts);
            return false;
        }
        self.add_rest(id, body, counts, now);
        true
    }

    /// A later part of a batch that [`add`](Self::add) took: its events left their queues with the first, so it stays.
    pub(crate) fn add_rest(
        &mut self,
        id: Arc<str>,
        body: Arc<str>,
        counts: BatchCounts,
        now: Instant,
    ) {
        self.stats.pending_bytes += body.len();
        self.batches.push_back(Held {
            id,
            body,
            counts,
            created: now,
            sent: None,
        });
    }

    /// The oldest batch that is due, as id and body, marked as sent.
    pub(crate) fn next_due(&mut self, now: Instant) -> Option<(Arc<str>, Arc<str>)> {
        self.expire(now);
        let held = self
            .batches
            .iter_mut()
            .find(|held| held.sent.is_none_or(|at| now - at >= RESEND_AFTER))?;
        if held.sent.replace(now).is_some() {
            self.stats.resent_batches += 1;
        }
        Some((held.id.clone(), held.body.clone()))
    }

    pub(crate) fn receipt(&mut self, id: &str, accepted: bool) {
        if !accepted {
            return;
        }
        let Some(at) = self.batches.iter().position(|held| &*held.id == id) else {
            return;
        };
        if let Some(held) = self.batches.remove(at) {
            self.stats.pending_bytes -= held.body.len();
            self.stats.accepted_batches += 1;
        }
    }

    /// Accounts a batch that goes away unconfirmed.
    pub(crate) fn discard(&mut self, counts: BatchCounts) {
        self.stats.dropped_batches += 1;
        self.stats.dropped_events = self
            .stats
            .dropped_events
            .saturating_add(counts.events as u64);
        if counts.trace != Default::default() {
            let lost = self.lost.get_or_insert_default();
            lost.events += counts.events;
            lost.trace.significant += counts.trace.significant;
            lost.trace.watched += counts.trace.watched;
            lost.trace.noise += counts.trace.noise;
        }
    }

    /// The batches with trace events lost since the last call, summed.
    pub(crate) fn take_lost(&mut self) -> Option<BatchCounts> {
        self.lost.take()
    }

    pub(crate) fn pending(&self) -> usize {
        self.batches.len()
    }

    pub(crate) fn stats(&self) -> DeliveryStats {
        DeliveryStats {
            pending_batches: self.batches.len(),
            ..self.stats.clone()
        }
    }

    fn expire(&mut self, now: Instant) {
        // Batches are in the order they came in, so the expired ones are in front.
        while let Some(front) = self.batches.front()
            && now - front.created >= self.limits.ttl
        {
            if let Some(held) = self.batches.pop_front() {
                self.stats.pending_bytes -= held.body.len();
                self.discard(held.counts);
            }
        }
    }
}

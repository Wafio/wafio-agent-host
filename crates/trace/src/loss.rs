//! Counts lost events by class, in total and in the last minutes, and reports each loss as an event of its own.

mod alerts;
#[cfg(test)]
mod tests;

use std::time::Duration;

use wafio_host_model::{Timestamp, trace::ClassCounts};

pub(crate) use alerts::{ByKind, RingLoss, Watch};

/// The status reports the loss of this long, not every loss since the start.
pub(crate) const WINDOW: Duration = Duration::from_secs(MINUTES as u64 * 60);
const MINUTES: usize = 60;

/// What was lost since the start, by where.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Totals {
    /// The shared ring was full. The kernel knows no class, so it counts as significant.
    pub(crate) kernel: u64,
    /// The send queue was full.
    pub(crate) queue: ClassCounts,
    /// The control plane never confirmed the batch.
    pub(crate) delivery: ClassCounts,
}

/// A counter below its last value started again with a new object, so all of it is new.
fn risen(before: u64, now: u64) -> u64 {
    now.checked_sub(before).unwrap_or(now)
}

fn risen_by_class(before: ClassCounts, now: ClassCounts) -> ClassCounts {
    ClassCounts {
        significant: risen(before.significant, now.significant),
        watched: risen(before.watched, now.watched),
        noise: risen(before.noise, now.noise),
    }
}

impl Totals {
    pub(crate) fn since(&self, before: &Self) -> Self {
        Self {
            kernel: risen(before.kernel, self.kernel),
            queue: risen_by_class(before.queue, self.queue),
            delivery: risen_by_class(before.delivery, self.delivery),
        }
    }

    fn by_class(&self) -> ClassCounts {
        let significant = [self.kernel, self.delivery.significant]
            .into_iter()
            .fold(self.queue.significant, u64::saturating_add);
        ClassCounts {
            significant,
            watched: self.queue.watched.saturating_add(self.delivery.watched),
            noise: self.queue.noise.saturating_add(self.delivery.noise),
        }
    }
}

#[derive(Clone, Copy, Default)]
struct Bucket {
    /// Since 1970.
    minute: i64,
    counts: ClassCounts,
}

/// The loss of each of the last minutes.
pub(crate) struct History {
    before: Totals,
    buckets: [Bucket; MINUTES],
    last: Option<Timestamp>,
}

fn minute_of(at: Timestamp) -> i64 {
    at.unix_nanos().div_euclid(60_000_000_000)
}

fn add(into: &mut ClassCounts, counts: ClassCounts) {
    into.significant = into.significant.saturating_add(counts.significant);
    into.watched = into.watched.saturating_add(counts.watched);
    into.noise = into.noise.saturating_add(counts.noise);
}

impl History {
    pub(crate) fn new() -> Self {
        Self {
            before: Totals::default(),
            buckets: [Bucket::default(); MINUTES],
            last: None,
        }
    }

    /// Books what rose since the last call on the minute of `now`.
    pub(crate) fn observe(&mut self, now: Timestamp, totals: Totals) {
        let lost = totals.since(&self.before).by_class();
        self.before = totals;
        if lost.total() == 0 {
            return;
        }
        let minute = minute_of(now);
        let slot = usize::try_from(minute.rem_euclid(MINUTES as i64)).unwrap_or(0);
        if let Some(bucket) = self.buckets.get_mut(slot) {
            if bucket.minute != minute {
                *bucket = Bucket {
                    minute,
                    counts: ClassCounts::default(),
                };
            }
            add(&mut bucket.counts, lost);
        }
        self.last = Some(now);
    }

    /// The loss of the last hour by class, and when the last loss of all was.
    pub(crate) fn recent(&self, now: Timestamp) -> (ClassCounts, Option<Timestamp>) {
        let minute = minute_of(now);
        let window = minute - MINUTES as i64 + 1..=minute;
        let mut counts = ClassCounts::default();
        for bucket in &self.buckets {
            if window.contains(&bucket.minute) {
                add(&mut counts, bucket.counts);
            }
        }
        (counts, self.last)
    }
}

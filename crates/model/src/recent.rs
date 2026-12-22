//! The newest records of a stream, read by many clients without taking them away.

use std::collections::VecDeque;

#[derive(Clone, Debug, PartialEq)]
pub struct RecentPage<T> {
    /// Oldest first.
    pub records: Vec<T>,
    /// The position to read on from.
    pub last: u64,
    /// Records that were overwritten before this client read them.
    pub skipped: u64,
}

/// Overwrites its oldest record when full.
#[derive(Clone, Debug)]
pub struct RecentRing<T> {
    records: VecDeque<T>,
    capacity: usize,
    /// Position of the newest record; 0 before the first one.
    newest: u64,
}

impl<T: Clone> RecentRing<T> {
    /// Holds at least one record.
    pub fn new(capacity: usize) -> Self {
        let capacity = capacity.max(1);
        Self {
            records: VecDeque::with_capacity(capacity),
            capacity,
            newest: 0,
        }
    }

    pub fn push(&mut self, record: T) {
        if self.records.len() == self.capacity {
            self.records.pop_front();
        }
        self.records.push_back(record);
        self.newest += 1;
    }

    /// At most `limit` records `keep` takes: those after the position `after`, or the newest ones without it.
    pub fn page(
        &self,
        after: Option<u64>,
        limit: usize,
        keep: impl Fn(&T) -> bool,
    ) -> RecentPage<T> {
        let Some(after) = after else {
            let kept = self.records.iter().rev().filter(|record| keep(record));
            let mut records: Vec<T> = kept.take(limit).cloned().collect();
            records.reverse();
            return RecentPage {
                records,
                last: self.newest,
                skipped: 0,
            };
        };
        // The positions held are `oldest..=newest`.
        let oldest = self.newest + 1 - self.records.len() as u64;
        let wanted = after.saturating_add(1);
        let passed = usize::try_from(wanted.saturating_sub(oldest)).unwrap_or(usize::MAX);
        let mut page = RecentPage {
            records: Vec::new(),
            // A position from before a restart reads on from the newest record.
            last: self.newest,
            skipped: oldest.saturating_sub(wanted),
        };
        for (position, record) in (oldest..).zip(&self.records).skip(passed) {
            if !keep(record) {
                continue;
            }
            if page.records.len() == limit {
                page.last = position - 1;
                break;
            }
            page.records.push(record.clone());
        }
        page
    }
}

#[cfg(test)]
mod tests;

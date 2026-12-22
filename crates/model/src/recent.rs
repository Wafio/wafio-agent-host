//! The newest records of a stream, read by many clients without taking them away.

#![allow(
    unused_variables,
    dead_code,
    reason = "stub: remove with the first real body"
)]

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
    pub fn new(capacity: usize) -> Self {
        todo!()
    }

    pub fn push(&mut self, record: T) {
        todo!()
    }

    /// At most `limit` records `keep` takes: those after the position `after`, or the newest ones without it.
    pub fn page(
        &self,
        after: Option<u64>,
        limit: usize,
        keep: impl Fn(&T) -> bool,
    ) -> RecentPage<T> {
        todo!()
    }
}

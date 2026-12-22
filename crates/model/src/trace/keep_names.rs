//! Which events matter most when the agent has to drop some.

#![allow(
    unused_variables,
    dead_code,
    reason = "stub: remove with the first real body"
)]

use std::collections::HashMap;

use super::TraceEvent;

/// Of a path component that keeps an `openat`: it counts as the last component of a read.
pub const KEEP_NAME: u8 = 1;
/// It counts as any component of a read.
pub const KEEP_DIRECTORY: u8 = 2;
/// It counts for writes only.
pub const KEEP_WRITE: u8 = 4;

/// Dropped from the last to the first. An event that never went through the queue counts as significant.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum QueueClass {
    /// The control plane always stores it.
    #[default]
    Significant,
    /// Below medium, and it opens a file someone watches.
    Watched,
    /// File and network events below medium.
    Noise,
}

/// A number for each [`QueueClass`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClassCounts {
    pub significant: u64,
    pub watched: u64,
    pub noise: u64,
}

impl ClassCounts {
    pub fn add(&mut self, class: QueueClass, count: u64) {
        let counter = match class {
            QueueClass::Significant => &mut self.significant,
            QueueClass::Watched => &mut self.watched,
            QueueClass::Noise => &mut self.noise,
        };
        *counter = counter.saturating_add(count);
    }

    pub fn total(&self) -> u64 {
        self.significant
            .saturating_add(self.watched)
            .saturating_add(self.noise)
    }
}

/// Path components, in lower case, whose `openat` neither the kernel nor the send queue drops early.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeepNames {
    names: HashMap<Box<str>, u8>,
}

impl KeepNames {
    /// The files whose access the control plane rates medium or higher.
    pub fn builtin() -> Self {
        todo!()
    }

    /// Adds a component a policy names, with the `KEEP_*` bits it needs.
    pub fn insert(&mut self, component: &str, bits: u8) {
        todo!()
    }

    /// The components with their `KEEP_*` bits, for the kernel's copy.
    pub fn iter(&self) -> impl Iterator<Item = (&str, u8)> {
        self.names.iter().map(|(name, bits)| (&**name, *bits))
    }

    pub fn class_of(&self, event: &TraceEvent) -> QueueClass {
        todo!()
    }
}

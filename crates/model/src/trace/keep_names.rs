//! Which events matter most when the agent has to drop some.

mod builtin;

use std::collections::HashMap;

use super::{Action, Category, EventKind, Severity, TraceEvent};

/// Of a path component that keeps an `openat`: it counts as the last component of a read.
pub const KEEP_NAME: u8 = 1;
/// It counts as any component of a read.
pub const KEEP_DIRECTORY: u8 = 2;
/// It counts for writes only.
pub const KEEP_WRITE: u8 = 4;

/// The access mode bits of the `open` flags, and the bit that truncates.
const O_ACCMODE: u32 = 0o3;
const O_TRUNC: u32 = 0o1000;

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
        let mut names = Self::default();
        for (bits, components) in [
            (KEEP_NAME, builtin::NAMES),
            (KEEP_DIRECTORY, builtin::DIRECTORIES),
            (KEEP_WRITE, builtin::WRITTEN),
        ] {
            for component in components {
                names.insert(component, bits);
            }
        }
        names
    }

    /// Adds a component a policy names, with the `KEEP_*` bits it needs.
    pub fn insert(&mut self, component: &str, bits: u8) {
        if component.is_empty() {
            return;
        }
        *self
            .names
            .entry(component.to_lowercase().into())
            .or_default() |= bits;
    }

    /// The components with their `KEEP_*` bits, for the kernel's copy.
    pub fn iter(&self) -> impl Iterator<Item = (&str, u8)> {
        self.names.iter().map(|(name, bits)| (&**name, *bits))
    }

    pub fn class_of(&self, event: &TraceEvent) -> QueueClass {
        if !is_noise(event) {
            QueueClass::Significant
        } else if self.keeps(event) {
            QueueClass::Watched
        } else {
            QueueClass::Noise
        }
    }

    /// The rules by which the kernel holds an `openat` back from shedding, on the path the agent has cleaned.
    fn keeps(&self, event: &TraceEvent) -> bool {
        if event.kind != EventKind::OPENAT || event.filename.is_empty() {
            return false;
        }
        let write = event.flags & O_ACCMODE != 0 || event.flags & O_TRUNC != 0;
        // The directory of a relative path is unknown here, so any write of one stays.
        if write && !event.filename.starts_with('/') {
            return true;
        }
        let path = event.filename.strip_suffix('/').unwrap_or(&event.filename);
        let mut components = path.split('/').peekable();
        while let Some(component) = components.next() {
            let Some(bits) = self.bits(component) else {
                continue;
            };
            let last = components.peek().is_none();
            if write || bits & KEEP_DIRECTORY != 0 || (last && bits & KEEP_NAME != 0) {
                return true;
            }
        }
        false
    }

    /// Allocates only for a component that is not already in lower case: this runs for each file event.
    fn bits(&self, component: &str) -> Option<u8> {
        let lower = component
            .bytes()
            .all(|byte| byte.is_ascii() && !byte.is_ascii_uppercase());
        if lower {
            self.names.get(component).copied()
        } else {
            self.names.get(component.to_lowercase().as_str()).copied()
        }
    }
}

/// An observed file or network event below medium. The control plane stores one only after it raises it, and always
/// stores everything else.
fn is_noise(event: &TraceEvent) -> bool {
    !event.outcome_update
        && event.action == Action::Monitor
        && event.severity < Severity::Medium
        && !event
            .category
            .intersects(Category::PROCESS.union(Category::SECURITY))
}

#[cfg(test)]
mod tests;

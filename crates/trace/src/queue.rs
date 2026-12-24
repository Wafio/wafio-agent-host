//! The bounded queue of events to send. It drops noise first, then watched events, then significant ones.
//!
//! Among the significant ones those an operator acts on at once are dropped later, and kills last of all, so that a flood
//! of ordinary process events, or of high ones, cannot push out a kill.

use std::{borrow::Cow, collections::VecDeque, sync::Arc};

use wafio_host_model::trace::{
    Action, ClassCounts, ContainerInfo, QueueClass, Severity, TraceEvent,
};

#[cfg(test)]
mod tests;

const MAX_EVENTS: usize = 32_768;
/// Of the strings of the queued events: a local process chooses how long its paths and arguments are.
const MAX_BYTES: usize = 16 << 20;
/// A drained queue larger than this gives its memory back.
const KEPT_CAPACITY: usize = 1024;

/// Queues by the order they are dropped in, the last one first.
const KILL: usize = 0;
const URGENT: usize = 1;
const SIGNIFICANT: usize = 2;
const WATCHED: usize = 3;
const NOISE: usize = 4;

#[derive(Clone, Debug)]
pub struct QueuedEvent {
    pub event: Arc<TraceEvent>,
    pub class: QueueClass,
    pub container: Option<Arc<ContainerInfo>>,
}

/// An event in the queue.
#[derive(Debug)]
pub(crate) struct Queued {
    pub(crate) item: QueuedEvent,
    /// The generation of the filter that let it through; `None` while its container is unknown.
    pub(crate) decided: Option<u64>,
}

struct Entry {
    order: u64,
    bytes: usize,
    queued: Queued,
}

pub(crate) struct SendQueue {
    queues: [VecDeque<Entry>; 5],
    max_events: usize,
    max_bytes: usize,
    length: usize,
    bytes: usize,
    pushed: u64,
    lost: ClassCounts,
}

impl SendQueue {
    pub(crate) fn new() -> Self {
        Self::bounded(MAX_EVENTS, MAX_BYTES)
    }

    fn bounded(max_events: usize, max_bytes: usize) -> Self {
        Self {
            queues: Default::default(),
            max_events,
            max_bytes,
            length: 0,
            bytes: 0,
            pushed: 0,
            lost: ClassCounts::default(),
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.length
    }

    /// An event waits that should not wait for the next batch: high or worse, enforced, or the result of a kill.
    pub(crate) fn urgent(&self) -> bool {
        self.queues
            .iter()
            .take(URGENT + 1)
            .any(|queue| !queue.is_empty())
    }

    pub(crate) fn lost(&self) -> ClassCounts {
        self.lost
    }

    /// With the queue full the oldest event of the most droppable queue makes room, or `queued` is dropped itself when
    /// everything that waits matters more.
    pub(crate) fn push(&mut self, queued: Queued) {
        let rank = rank(&queued.item);
        let bytes = text_bytes(&queued.item.event);
        while self.length >= self.max_events || self.bytes.saturating_add(bytes) > self.max_bytes {
            let victim = self.queues.iter().rposition(|queue| !queue.is_empty());
            let Some(entry) = victim.filter(|&at| at >= rank).and_then(|at| self.take(at)) else {
                self.lost.add(queued.item.class, 1);
                return;
            };
            self.lost.add(entry.queued.item.class, 1);
        }
        self.pushed += 1;
        self.length += 1;
        self.bytes += bytes;
        if let Some(queue) = self.queues.get_mut(rank) {
            queue.push_back(Entry {
                order: self.pushed,
                bytes,
                queued,
            });
        }
    }

    /// Moves at most `limit` events to `out`, oldest first.
    pub(crate) fn pop(&mut self, limit: usize, out: &mut Vec<Queued>) {
        for _ in 0..limit {
            let fronts = self.queues.iter().enumerate();
            let oldest = fronts
                .filter_map(|(at, queue)| Some((queue.front()?.order, at)))
                .min();
            let Some(entry) = oldest.and_then(|(_, at)| self.take(at)) else {
                return;
            };
            out.push(entry.queued);
        }
    }

    fn take(&mut self, at: usize) -> Option<Entry> {
        let queue = self.queues.get_mut(at)?;
        let entry = queue.pop_front()?;
        if queue.is_empty() && queue.capacity() > KEPT_CAPACITY {
            *queue = VecDeque::new();
        }
        self.length -= 1;
        self.bytes -= entry.bytes;
        Some(entry)
    }
}

fn rank(item: &QueuedEvent) -> usize {
    let event = &item.event;
    let urgent =
        event.severity >= Severity::High || event.action != Action::Monitor || event.outcome_update;
    match item.class {
        QueueClass::Significant if event.action == Action::Kill || event.outcome_update => KILL,
        QueueClass::Significant if urgent => URGENT,
        QueueClass::Significant => SIGNIFICANT,
        QueueClass::Watched => WATCHED,
        QueueClass::Noise => NOISE,
    }
}

fn text_bytes(event: &TraceEvent) -> usize {
    let description = match &event.description {
        Cow::Borrowed(_) => 0,
        Cow::Owned(text) => text.len(),
    };
    let strings = [
        &event.id,
        &event.comm,
        &event.filename,
        &event.args,
        &event.cwd,
        &event.parent_comm,
        &event.grandparent_comm,
    ];
    strings.into_iter().map(|text| text.len()).sum::<usize>() + description
}

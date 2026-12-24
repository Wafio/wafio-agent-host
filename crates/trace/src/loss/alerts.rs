//! The events that say what was lost since the last check.

use std::fmt::Write;

use wafio_host_model::{
    Timestamp,
    trace::{Category, ClassCounts, EVENTS_LOST, EVENTS_SHED, Severity, TraceEvent, event_kind},
};

use super::{Totals, risen};

/// Kinds are numbered from 1.
pub(crate) type ByKind = [u64; 32];
/// The slot of the shed counters that holds the events, of any severity, over the share of one user.
const OVER_SHARE: u32 = 0;

/// Shedding this often in a row, or this much at once, is more than a burst.
const HIGH_STREAK: u32 = 6;
const HIGH_SHED: u64 = 100_000;

/// The kernel's counters of the rings.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct RingLoss {
    /// The shared ring refused.
    pub(crate) dropped: u64,
    /// Kill candidates that found their own ring full, and went to the shared one.
    pub(crate) priority_full: u64,
    /// Kill candidates that found both full.
    pub(crate) priority_lost: u64,
}

#[derive(Debug, PartialEq)]
pub(crate) struct Alert {
    /// Tells the events of one check apart in their ids.
    pub(crate) tag: &'static str,
    pub(crate) name: &'static str,
    pub(crate) severity: Severity,
    pub(crate) description: String,
}

impl Alert {
    pub(crate) fn event(self, id_prefix: &str, agent_pid: u32, now: Timestamp) -> TraceEvent {
        let nanos = now.unix_nanos();
        TraceEvent {
            id: format!("{id_prefix}-{}-{nanos}", self.tag).into(),
            name: self.name,
            category: Category::SECURITY,
            severity: self.severity,
            pid: agent_pid,
            // To the second.
            timestamp: Timestamp::from_unix_nanos(nanos - nanos.rem_euclid(1_000_000_000)),
            description: self.description.into(),
            ..TraceEvent::default()
        }
    }
}

/// The counters of the last check.
#[derive(Default)]
pub(crate) struct Watch {
    ring: RingLoss,
    agent: Totals,
    shed: ByKind,
    /// Checks in a row that found events shed.
    streak: u32,
}

impl Watch {
    /// The first counts to compare with: nothing before them is reported.
    pub(crate) fn from(ring: RingLoss, agent: Totals, shed: ByKind) -> Self {
        Self {
            ring,
            agent,
            shed,
            streak: 0,
        }
    }

    pub(crate) fn check(&mut self, ring: RingLoss, agent: Totals, shed: &ByKind) -> Vec<Alert> {
        let shed_alert = shedding(&self.shed, shed, self.streak + 1);
        self.streak = if shed_alert.is_some() {
            self.streak.saturating_add(1)
        } else {
            0
        };
        let alerts = [
            ring_loss(self.ring, ring),
            agent_loss(&agent.since(&self.agent)),
            shed_alert,
        ];
        (self.ring, self.agent, self.shed) = (ring, agent, *shed);
        alerts.into_iter().flatten().collect()
    }
}

fn ring_loss(before: RingLoss, now: RingLoss) -> Option<Alert> {
    let dropped = risen(before.dropped, now.dropped);
    let full = risen(before.priority_full, now.priority_full);
    let lost = risen(before.priority_lost, now.priority_lost);
    let severity = match (dropped, full, lost) {
        (0, 0, 0) => return None,
        (_, _, 1..) => Severity::High,
        (1.., ..) => Severity::Medium,
        _ => Severity::Low,
    };
    let mut parts = Vec::new();
    if lost > 0 {
        parts.push(format!(
            "{lost} kill-candidate events lost with both rings full; a userspace kill policy may not have fired"
        ));
    }
    if full > 0 {
        parts.push(format!(
            "{full} kill-candidate events overflowed the priority ring"
        ));
    }
    if dropped > 0 {
        parts.push(format!("{dropped} events dropped from the shared ring"));
    }
    Some(Alert {
        tag: "loss",
        name: EVENTS_LOST,
        severity,
        description: format!(
            "trace event loss since the last check: {}",
            parts.join("; ")
        ),
    })
}

fn by_class(counts: ClassCounts) -> String {
    format!(
        "{} process, security, medium+ or enforced; {} sensitive-file accesses below medium; {} other low-severity \
         file/network",
        counts.significant, counts.watched, counts.noise
    )
}

/// What the agent dropped itself; the loss in the kernel has its own event.
fn agent_loss(lost: &Totals) -> Option<Alert> {
    let (queue, delivery) = (lost.queue.total(), lost.delivery.total());
    if queue == 0 && delivery == 0 {
        return None;
    }
    let severity = if lost.queue.significant > 0 || lost.delivery.significant > 0 {
        Severity::High
    } else if lost.queue.watched > 0 || lost.delivery.watched > 0 {
        Severity::Medium
    } else {
        Severity::Low
    };
    let mut parts = Vec::new();
    if queue > 0 {
        parts.push(format!(
            "send queue full (events arrived faster than the agent sends them): {queue} dropped ({})",
            by_class(lost.queue)
        ));
    }
    if delivery > 0 {
        parts.push(format!(
            "{delivery} in batches the control plane never confirmed ({})",
            by_class(lost.delivery)
        ));
    }
    Some(Alert {
        tag: "agentloss",
        name: EVENTS_LOST,
        severity,
        description: format!(
            "trace events lost in the agent since the last check: {}",
            parts.join("; ")
        ),
    })
}

fn shedding(before: &ByKind, now: &ByKind, streak: u32) -> Option<Alert> {
    let (mut total, mut over) = (0_u64, 0_u64);
    let mut kinds = String::new();
    for ((&before, &now), id) in before.iter().zip(now).zip(0..) {
        let shed = risen(before, now);
        if shed == 0 {
            continue;
        }
        total = total.saturating_add(shed);
        if id == OVER_SHARE {
            over = shed;
            continue;
        }
        let name = event_kind(id).map_or("", |kind| kind.name);
        let space = if kinds.is_empty() { "" } else { " " };
        // Writing to a string does not fail.
        let _ = write!(kinds, "{space}{name}={shed}");
    }
    if total == 0 {
        return None;
    }
    let severity = if streak >= HIGH_STREAK || total >= HIGH_SHED || over > 0 {
        Severity::High
    } else {
        Severity::Medium
    };
    let shared = if over > 0 {
        format!(", and {over} events of any severity from users who sent more than their share")
    } else {
        String::new()
    };
    let repeated = if streak > 1 {
        format!(", shedding for {streak} consecutive checks")
    } else {
        String::new()
    };
    let low = total - over;
    Some(Alert {
        tag: "shed",
        name: EVENTS_SHED,
        severity,
        description: format!(
            "trace ring headroom: {low} low-severity events shed since the last check ({kinds}){shared}{repeated}; the \
             trace reader is behind - a flood of low-severity events can hide activity. MEDIUM and higher events, kill \
             candidates, credential changes and events the agent or ingest may raise are kept"
        ),
    })
}

#[cfg(test)]
mod tests;

//! The enforcement log: a bounded list with one row for each action, and the queue of rows to send.

use std::collections::VecDeque;
use std::time::{Duration, Instant, SystemTime};

use wafio_host_model::Timestamp;
use wafio_host_model::trace::{
    Action, EnforcementEntry, EnforcementMode, EnforcementPolicy, SignalOutcome, TraceEvent,
};

use crate::outcomes::Unsettled;

pub(crate) const MAX_ENTRIES: usize = 2000;

/// How long a kill row stays back for its result, which normally follows within microseconds.
pub(crate) const OUTCOME_HOLD: Duration = Duration::from_secs(2);

/// What a row says about its policy; it is copied, because the policy may change before the row is read.
#[derive(Clone, Debug, Default)]
pub(crate) struct Labels {
    pub policy_name: String,
    pub mitre_technique_id: String,
    pub mitre_technique_name: String,
    pub mitre_tactic: String,
    pub severity: String,
    pub tags: Vec<String>,
}

impl Labels {
    pub(crate) fn of(policy: &EnforcementPolicy) -> Self {
        Self {
            policy_name: policy.name.clone(),
            mitre_technique_id: policy.mitre_technique_id.clone(),
            mitre_technique_name: policy.mitre_technique_name.clone(),
            mitre_tactic: policy.mitre_tactic.clone(),
            severity: policy.severity.clone(),
            tags: policy.tags.clone(),
        }
    }

    /// A row that succeeded unless it is a kill, whose result is not known yet. The log stamps the time.
    pub(crate) fn entry(
        self,
        policy_id: u32,
        action: Action,
        mode: EnforcementMode,
        event: TraceEvent,
    ) -> EnforcementEntry {
        EnforcementEntry {
            timestamp: Timestamp::ZERO,
            policy_id,
            policy_name: self.policy_name,
            action,
            success: action != Action::Kill,
            failure_reason: String::new(),
            mode,
            event,
            mitre_technique_id: self.mitre_technique_id,
            mitre_technique_name: self.mitre_technique_name,
            mitre_tactic: self.mitre_tactic,
            severity: self.severity,
            tags: self.tags,
        }
    }
}

pub(crate) struct Row {
    pub entry: EnforcementEntry,
    pub sent: bool,
    /// Cleared from the view; still to be sent.
    hidden: bool,
    /// Since when the row waits for the result of its kill.
    pub awaiting: Option<Instant>,
    /// BPF-LSM refused the step that this kill answers.
    pub step_denied: bool,
}

/// The rows that were sent come first: rows are sent in order.
#[derive(Default)]
pub(crate) struct Log {
    pub rows: VecDeque<Row>,
    /// Kills that were sent as requested, so that a late result can be named.
    pub unsettled: VecDeque<Unsettled>,
    /// Rows lost before they were sent.
    dropped: u64,
    last_stamp_us: i64,
    hold_released: bool,
}

impl Log {
    pub(crate) fn push(
        &mut self,
        mut entry: EnforcementEntry,
        awaiting: Option<Instant>,
        step_denied: bool,
    ) {
        entry.timestamp = self.stamp();
        self.rows.push_back(Row {
            entry,
            sent: false,
            hidden: false,
            awaiting,
            step_denied,
        });
        if self.rows.len() <= MAX_ENTRIES {
            return;
        }
        if self.rows.front().is_some_and(|row| row.sent) {
            self.rows.pop_front();
            return;
        }
        // A flood of alerts must not push out the record of a kill.
        let index = self
            .rows
            .iter()
            .position(|r| r.entry.action != Action::Kill);
        self.rows.remove(index.unwrap_or(0));
        self.dropped += 1;
    }

    /// Later than every stamp before it, in the microseconds the control plane keeps, which tells two rows apart.
    fn stamp(&mut self) -> Timestamp {
        let now = Timestamp::from(SystemTime::now()).unix_nanos() / 1000;
        self.last_stamp_us = now.max(self.last_stamp_us + 1);
        Timestamp::from_unix_nanos(self.last_stamp_us * 1000)
    }

    fn held(&self, row: &Row, now: Instant) -> bool {
        !self.hold_released
            && row
                .awaiting
                .is_some_and(|since| now.saturating_duration_since(since) < OUTCOME_HOLD)
    }

    pub(crate) fn pending(&self, now: Instant) -> bool {
        let next = self.rows.iter().find(|row| !row.sent);
        next.is_some_and(|row| !self.held(row, now))
    }

    /// Up to `limit` rows (0: all), oldest first, stopping at the first kill that still waits for its result.
    pub(crate) fn drain(&mut self, limit: usize, now: Instant, out: &mut Vec<EnforcementEntry>) {
        let limit = if limit == 0 { usize::MAX } else { limit };
        let first = self.rows.iter().take_while(|row| row.sent).count();
        let ready = self
            .rows
            .iter()
            .skip(first)
            .take(limit)
            .take_while(|row| !self.held(row, now))
            .count();
        for row in self.rows.iter_mut().skip(first).take(ready) {
            if row.awaiting.take().is_some() {
                // Sent without its result, which is still on its way.
                row.entry.event.signal_outcome = Some(SignalOutcome::Requested);
            }
            let entry = &row.entry;
            if entry.action == Action::Kill
                && entry.event.signal_outcome == Some(SignalOutcome::Requested)
            {
                self.unsettled.push_back(Unsettled::of(row));
                if self.unsettled.len() > MAX_ENTRIES {
                    self.unsettled.pop_front();
                }
            }
            row.sent = true;
            out.push(row.entry.clone());
        }
        self.rows.retain(|row| !(row.sent && row.hidden));
    }

    pub(crate) fn release_hold(&mut self) {
        self.hold_released = true;
    }

    /// Up to `limit` rows (0: all), newest first.
    pub(crate) fn recent(&self, limit: usize) -> Vec<EnforcementEntry> {
        let limit = if limit == 0 { usize::MAX } else { limit };
        let shown = self.rows.iter().rev().filter(|row| !row.hidden);
        shown.take(limit).map(|row| row.entry.clone()).collect()
    }

    /// Empties the view. A row that was not sent yet stays in the queue.
    pub(crate) fn clear(&mut self) {
        self.rows.retain(|row| !row.sent);
        self.rows.iter_mut().for_each(|row| row.hidden = true);
    }

    pub(crate) fn dropped(&self) -> u64 {
        self.dropped
    }
}

#[cfg(test)]
mod tests;

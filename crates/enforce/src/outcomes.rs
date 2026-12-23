//! Joins a kill with its late result, before or after the row was sent.

use wafio_host_model::Timestamp;
use wafio_host_model::trace::{
    Action, EnforcementEntry, EnforcementMode, SignalOutcome, TraceEvent,
};

use crate::log::{Labels, Log, Row};

/// Why a kill did not go through.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct KillFailure {
    /// `Failed` or `Expired`.
    pub outcome: SignalOutcome,
    /// The process was gone before the signal.
    pub exited: bool,
    pub reason: String,
}

impl KillFailure {
    pub(crate) fn failed(reason: impl Into<String>) -> Self {
        Self {
            outcome: SignalOutcome::Failed,
            exited: false,
            reason: reason.into(),
        }
    }

    pub(crate) fn expired(reason: impl Into<String>) -> Self {
        Self {
            outcome: SignalOutcome::Expired,
            ..Self::failed(reason)
        }
    }

    pub(crate) fn exited() -> Self {
        Self {
            exited: true,
            ..Self::failed("process exited before kill")
        }
    }
}

/// What tells one kill from another: the policy (0 for a kill chain) and the event that caused it.
type Key = (u32, Timestamp, u32);

fn key(policy_id: u32, event: &TraceEvent) -> Key {
    (policy_id, event.timestamp, event.pid)
}

/// A kill that was sent before its result.
pub(crate) struct Unsettled {
    key: Key,
    labels: Labels,
    step_denied: bool,
}

impl Unsettled {
    pub(crate) fn of(row: &Row) -> Self {
        let entry = &row.entry;
        Self {
            key: key(entry.policy_id, &entry.event),
            labels: Labels {
                policy_name: entry.policy_name.clone(),
                mitre_technique_id: entry.mitre_technique_id.clone(),
                mitre_technique_name: entry.mitre_technique_name.clone(),
                mitre_tactic: entry.mitre_tactic.clone(),
                severity: entry.severity.clone(),
                tags: entry.tags.clone(),
            },
            step_denied: row.step_denied,
        }
    }
}

/// A step that BPF-LSM refused, of a process that was gone before the kill, was blocked: nothing was left to do.
fn settle(entry: &mut EnforcementEntry, step_denied: bool, result: Result<(), &KillFailure>) {
    let (success, outcome, reason) = match result {
        Ok(()) => (true, SignalOutcome::Accepted, ""),
        Err(failure) if step_denied && failure.exited => (true, SignalOutcome::Blocked, ""),
        Err(failure) => (false, failure.outcome, failure.reason.as_str()),
    };
    entry.success = success;
    entry.failure_reason = reason.to_owned();
    entry.event.signal_outcome = Some(outcome);
}

impl Log {
    /// The newest row of the kill of `event` that is still to be sent.
    fn waiting(&self, event: &TraceEvent) -> Option<usize> {
        let wanted = key(event.policy_id, event);
        self.rows
            .iter()
            .rposition(|row| !row.sent && key(row.entry.policy_id, &row.entry.event) == wanted)
    }

    /// Writes the result of a kill into its row. When that row is gone already, a new one carries the result, with
    /// the labels of the sent row or, for a kill not sent as requested, `current`.
    pub(crate) fn outcome(
        &mut self,
        event: &TraceEvent,
        result: Result<(), &KillFailure>,
        current: Labels,
    ) {
        if let Some(row) = self
            .waiting(event)
            .and_then(|index| self.rows.get_mut(index))
        {
            row.awaiting = None;
            row.entry.event.signal_error = event.signal_error;
            settle(&mut row.entry, row.step_denied, result);
            return;
        }
        let wanted = key(event.policy_id, event);
        let sent = self
            .unsettled
            .iter()
            .rposition(|sent| sent.key == wanted)
            .and_then(|index| self.unsettled.remove(index));
        let step_denied = sent.as_ref().is_some_and(|sent| sent.step_denied);
        let labels = sent.map_or(current, |sent| sent.labels);
        let mode = EnforcementMode::DeferredOutcome;
        let mut entry = labels.entry(event.policy_id, Action::Kill, mode, event.clone());
        settle(&mut entry, step_denied, result);
        self.push(entry, None, step_denied);
    }

    /// The kill was left to the kernel, which may take long: the row goes out as requested.
    pub(crate) fn requested(&mut self, event: &TraceEvent) {
        let Some(row) = self
            .waiting(event)
            .and_then(|index| self.rows.get_mut(index))
        else {
            return;
        };
        row.awaiting = None;
        if row.entry.mode != EnforcementMode::Correlation {
            row.entry.mode = EnforcementMode::Deferred;
        }
        row.entry.event.signal_outcome = Some(SignalOutcome::Requested);
        row.entry.success = false;
    }

    /// A request for the process is on its way already, so a policy's repeated match is no new attempt. The record
    /// of a completed kill chain stays.
    pub(crate) fn coalesced(&mut self, event: &TraceEvent) {
        let Some(index) = self.waiting(event) else {
            return;
        };
        let chain = self
            .rows
            .get(index)
            .is_some_and(|row| row.entry.mode == EnforcementMode::Correlation);
        if chain {
            self.requested(event);
        } else {
            self.rows.remove(index);
        }
    }
}

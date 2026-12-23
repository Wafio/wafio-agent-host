//! Ends the process of a matched event: the protected check, a verified signal, then the kernel's deferred one.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use tracing::{info, warn};
use wafio_host_model::trace::{SignalOutcome, TraceEvent};
use wafio_host_protect::{Glance, ProcessRef, Protection};

use crate::checks::Checked;
use crate::clock::monotonic_ns;
use crate::deferred::Queued;
use crate::enforcer::lock;
use crate::outcomes::KillFailure;
use crate::{Enforcer, KillOutcome};

/// The key of the walk of the configured paths among the checks; no process has it.
const CONFIGURED_PATHS: u32 = 0;

const REFUSAL_REPEAT: Duration = Duration::from_secs(60);
const MAX_REFUSALS: usize = 1024;

/// The refusals logged lately, by policy and process. The journal's daemon is protected, so a line for every refused
/// event of a policy that matches it would make it open files again, without end.
#[derive(Default)]
pub(crate) struct Refusals(HashMap<(u32, u32), (Instant, u64)>);

impl Refusals {
    /// The number left out since the last line when this one is to be written, else nothing.
    fn note(&mut self, key: (u32, u32), now: Instant) -> Option<u64> {
        let left_out = match self.0.get_mut(&key) {
            Some((at, left_out)) if now.duration_since(*at) < REFUSAL_REPEAT => {
                *left_out += 1;
                return None;
            }
            Some((_, left_out)) => *left_out,
            None => 0,
        };
        if self.0.len() >= MAX_REFUSALS {
            self.0.clear();
        }
        self.0.insert(key, (now, 0));
        Some(left_out)
    }
}

fn process(event: &TraceEvent) -> ProcessRef<'_> {
    ProcessRef {
        pid: event.pid,
        start_ns: event.process_start_ns,
        comm: &event.comm,
    }
}

impl Enforcer {
    /// The row of the kill is in the log; this writes its result there and on the event.
    ///
    /// It runs on a thread that reads events, so all that can wait for a process or for a file system runs beside it.
    /// A kill that has to wait longer is stored as requested, and its result follows.
    pub(crate) fn kill(&self, event: &mut TraceEvent) {
        let protect = self.inner.protect.clone();
        // Without an answer in time the last walk stands.
        self.inner
            .checks
            .run(CONFIGURED_PATHS, move || protect.refresh_paths(), |()| ());
        match self.inner.protect.glance(process(event)) {
            Glance::Protected(protection) => self.deliver(event, Some(protection)),
            Glance::Unprotected => self.deliver(event, None),
            Glance::Candidate => self.kill_candidate(event),
        }
    }

    fn kill_candidate(&self, event: &mut TraceEvent) {
        let (enforcer, late) = (self.clone(), self.clone());
        let mut target = event.clone();
        let check = move || {
            let protection = enforcer.inner.protect.protects(process(&target));
            enforcer.deliver(&mut target, protection);
            target
        };
        let checked = self
            .inner
            .checks
            .run(event.pid, check, move |target| late.store_late(target));
        match checked {
            Checked::Done(target) => event.signal_outcome = target.signal_outcome,
            Checked::Pending => {
                event.signal_outcome = Some(SignalOutcome::Requested);
                info!(
                    "userspace kill pid={} policy={} waits for the protection check",
                    event.pid, event.policy_id
                );
            }
            Checked::Refused => {
                let reason = "not killed: earlier protection checks have not answered";
                self.failed(event, KillFailure::failed(reason));
            }
        }
    }

    /// The log has the result already. One that is left to the kernel is still to come.
    fn store_late(&self, mut event: TraceEvent) {
        if event.signal_outcome != Some(SignalOutcome::Requested) {
            event.outcome_update = true;
            lock(&self.inner.late).push(event);
        }
    }

    /// Whether the process is known not to be protected. No answer in time counts as protected.
    pub(crate) fn unprotected(&self, process: ProcessRef<'_>) -> bool {
        match self.inner.protect.glance(process) {
            Glance::Protected(_) => false,
            Glance::Unprotected => true,
            Glance::Candidate => {
                let ProcessRef { pid, start_ns, .. } = process;
                let (protect, comm) = (self.inner.protect.clone(), process.comm.to_owned());
                let check = move || {
                    let comm = &comm;
                    let process = ProcessRef {
                        pid,
                        start_ns,
                        comm,
                    };
                    protect.protects(process).is_none()
                };
                self.inner.checks.run(pid, check, |_| ()) == Checked::Done(true)
            }
        }
    }

    fn deliver(&self, event: &mut TraceEvent, protection: Option<Protection>) {
        let (pid, policy) = (event.pid, event.policy_id);
        if let Some(protection) = protection {
            let reason = format!("refusing to kill protected process: {}", protection.reason);
            let noted = lock(&self.inner.refusals).note((policy, pid), Instant::now());
            if let Some(left_out) = noted {
                let more = match left_out {
                    0 => String::new(),
                    n => format!(" ({n} more since the last line)"),
                };
                warn!("userspace kill pid={pid} policy={policy} refused: {reason}{more}");
            }
            return self.settle(event, Err(KillFailure::failed(reason)));
        }
        match self.inner.signals.kill(process(event)) {
            KillOutcome::Accepted => {
                info!("userspace kill pid={pid} policy={policy} delivered via verified pidfd");
                self.settle(event, Ok(()));
            }
            KillOutcome::Exited => self.failed(event, KillFailure::exited()),
            KillOutcome::Failed(reason) => self.failed(event, KillFailure::failed(reason)),
            KillOutcome::Unverified(reason) => {
                if self.inner.signals.supported() {
                    info!(
                        "userspace kill pid={pid} policy={policy}: {reason}; falling back to deferred kernel request"
                    );
                }
                self.defer(event);
            }
        }
    }

    fn defer(&self, event: &mut TraceEvent) {
        let (pid, policy) = (event.pid, event.policy_id);
        // Held until the row says requested, so the result cannot be written first.
        let mut deferred = lock(&self.inner.deferred);
        let queued = deferred.request(event, self.inner.settings.agent_pid, monotonic_ns());
        match queued {
            Ok(queued) => {
                event.signal_outcome = Some(SignalOutcome::Requested);
                let mut log = lock(&self.inner.log);
                match queued {
                    Queued::Requested => log.requested(event),
                    Queued::Coalesced => log.coalesced(event),
                }
                drop(log);
                drop(deferred);
                info!("deferred signal requested pid={pid} policy={policy}");
            }
            Err(failure) => {
                drop(deferred);
                self.failed(event, failure);
            }
        }
    }

    fn failed(&self, event: &mut TraceEvent, failure: KillFailure) {
        warn!(
            "userspace kill pid={} policy={} failed: {}",
            event.pid, event.policy_id, failure.reason
        );
        self.settle(event, Err(failure));
    }

    fn settle(&self, event: &mut TraceEvent, result: Result<(), KillFailure>) {
        event.signal_outcome = Some(match &result {
            Ok(()) => SignalOutcome::Accepted,
            Err(failure) => failure.outcome,
        });
        let labels = self.labels(event.policy_id);
        lock(&self.inner.log).outcome(event, result.as_ref().copied(), labels);
    }

    /// Collects the results of the kills left to the kernel or to a slow check; they go to the send queue as updates of events that were
    /// stored before. It also ends the arms whose time is up, so call it every 50 ms, also when no kill is left to the
    /// kernel.
    pub fn take_outcomes(&self, out: &mut Vec<TraceEvent>) {
        if let Some(lsm) = &self.inner.lsm
            && let Err(error) = lock(lsm).expire_arms()
        {
            warn!("BPF-LSM: end an expired arm: {error}");
        }
        out.append(&mut lock(&self.inner.late));
        let finished = lock(&self.inner.deferred).collect(monotonic_ns());
        for request in finished {
            let labels = self.labels(request.event.policy_id);
            let result = request.result.as_ref().copied();
            lock(&self.inner.log).outcome(&request.event, result, labels);
            out.push(request.event);
        }
    }
}

#[cfg(test)]
mod tests;

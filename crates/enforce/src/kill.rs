//! Ends the process of a matched event: the protected check, a verified signal, then the kernel's deferred one.

use tracing::{info, warn};
use wafio_host_model::trace::{SignalOutcome, TraceEvent};
use wafio_host_protect::ProcessRef;

use crate::clock::monotonic_ns;
use crate::deferred::Queued;
use crate::enforcer::lock;
use crate::outcomes::KillFailure;
use crate::{Enforcer, KillOutcome};

impl Enforcer {
    /// The row of the kill is in the log; this writes its result there and on the event.
    pub(crate) fn kill(&self, event: &mut TraceEvent) {
        let (pid, policy) = (event.pid, event.policy_id);
        let process = ProcessRef {
            pid,
            start_ns: event.process_start_ns,
            comm: &event.comm,
        };
        if let Some(protection) = self.inner.protect.protects(process) {
            let reason = format!("refusing to kill protected process: {}", protection.reason);
            warn!("userspace kill pid={pid} policy={policy} refused: {reason}");
            return self.settle(event, Err(KillFailure::failed(reason)));
        }
        match self.inner.signals.kill(process) {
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

    /// Collects the results of the kills left to the kernel; they go to the send queue as updates of events that were
    /// stored before. It also ends the arms whose time is up, so call it every 50 ms, also when no kill is left to the
    /// kernel.
    pub fn take_outcomes(&self, out: &mut Vec<TraceEvent>) {
        if let Some(lsm) = &self.inner.lsm
            && let Err(error) = lock(lsm).expire_arms()
        {
            warn!("BPF-LSM: end an expired arm: {error}");
        }
        let finished = lock(&self.inner.deferred).collect(monotonic_ns());
        for request in finished {
            let labels = self.labels(request.event.policy_id);
            let result = request.result.as_ref().copied();
            lock(&self.inner.log).outcome(&request.event, result, labels);
            out.push(request.event);
        }
    }
}

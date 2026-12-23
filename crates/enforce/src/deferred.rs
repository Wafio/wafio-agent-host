//! Asks the kernel to kill a process at its next traced call, and collects the result.

use std::collections::BTreeMap;

use wafio_host_bpf::BoxMap;
use wafio_host_bpf::abi::{
    DEFERRED_CLAIMED, DEFERRED_DONE, DEFERRED_EXPIRED, DEFERRED_NEW, DEFERRED_PENDING,
    DEFERRED_REFUSED, DeferredSignal,
};
use wafio_host_model::trace::{SignalOutcome, TraceEvent};

use crate::clock::NS_PER_SECOND;
use crate::outcomes::KillFailure;

/// From the event: a process that makes no traced call by then is left alone.
const REQUEST_LIFE_NS: u64 = NS_PER_SECOND;
/// A claim is finished within one program run. One still open this long after its expiry was given up.
const CLAIM_GRACE_NS: u64 = NS_PER_SECOND;

/// What the queued request did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Queued {
    Requested,
    /// A request for this process waits already; it answers for this event as well.
    Coalesced,
}

/// A request that will not change any more.
pub(crate) struct Finished {
    /// The event that asked for the kill, as an update of the one stored before.
    pub event: TraceEvent,
    pub result: Result<(), KillFailure>,
}

struct Waiting {
    event: TraceEvent,
    /// What was written, for when the entry cannot be found.
    request: DeferredSignal,
}

pub(crate) struct Deferred {
    map: Option<BoxMap<u32, DeferredSignal>>,
    /// By process id, the key of the map, so the map's capacity bounds it.
    waiting: BTreeMap<u32, Waiting>,
    finished: Vec<Finished>,
}

fn done(record: &DeferredSignal, now: u64) -> bool {
    match record.state {
        // A weakly ordered CPU may show the state before the result.
        DEFERRED_DONE => record.result != DEFERRED_PENDING,
        DEFERRED_CLAIMED => now >= record.expires_ns.saturating_add(CLAIM_GRACE_NS),
        DEFERRED_NEW => now >= record.expires_ns,
        _ => false,
    }
}

fn finish(mut event: TraceEvent, record: &DeferredSignal) -> Finished {
    let result = if record.state != DEFERRED_DONE || record.result == DEFERRED_EXPIRED {
        Err(KillFailure::expired(
            "deferred termination expired before a covered hook",
        ))
    } else if record.result == 0 {
        Ok(())
    } else {
        event.signal_error = record.result;
        Err(KillFailure::failed(if record.result == DEFERRED_REFUSED {
            "deferred signal refused (-1): protected process or not permitted".to_owned()
        } else {
            format!("deferred signal failed: {}", record.result)
        }))
    };
    event.signal_outcome = Some(match &result {
        Ok(()) => SignalOutcome::Accepted,
        Err(failure) => failure.outcome,
    });
    event.outcome_update = true;
    Finished { event, result }
}

impl Deferred {
    pub(crate) fn new(map: Option<BoxMap<u32, DeferredSignal>>) -> Self {
        Self {
            map,
            waiting: BTreeMap::new(),
            finished: Vec::new(),
        }
    }

    pub(crate) fn available(&self) -> bool {
        self.map.is_some()
    }

    pub(crate) fn request(
        &mut self,
        event: &TraceEvent,
        agent_pid: u32,
        now: u64,
    ) -> Result<Queued, KillFailure> {
        let Some(map) = self.map.as_mut() else {
            return Err(KillFailure::failed(
                "deferred termination unsupported by loaded trace object",
            ));
        };
        if event.pid <= 1 || event.pid == agent_pid {
            return Err(KillFailure::failed("protected process"));
        }
        if event.process_start_ns == 0 {
            return Err(KillFailure::failed("stable process identity unavailable"));
        }
        let fresh = event.monotonic_ns != 0
            && now
                .checked_sub(event.monotonic_ns)
                .is_some_and(|age| age < REQUEST_LIFE_NS);
        if !fresh {
            return Err(KillFailure::expired(
                "event expired before deferred request",
            ));
        }
        if let Some(waiting) = self.waiting.get(&event.pid) {
            let held = waiting.event.process_start_ns;
            if held == event.process_start_ns {
                return Ok(Queued::Coalesced);
            }
            // Two threads read the events, so one of the earlier process of this id can come last.
            if event.process_start_ns < held {
                return Err(KillFailure::exited());
            }
            // The id was reused, so the process of the old request is gone. The map entry goes first: a request
            // that is no longer waiting is never collected.
            let record = map.get(&event.pid).ok().flatten();
            let record = record.unwrap_or(waiting.request);
            map.remove(&event.pid).map_err(queue_failed)?;
            if let Some(old) = self.waiting.remove(&event.pid) {
                self.finished.push(finish(old.event, &record));
            }
        }
        let request = DeferredSignal {
            process_start_ns: event.process_start_ns,
            expires_ns: event.monotonic_ns.saturating_add(REQUEST_LIFE_NS),
            state: DEFERRED_NEW,
            result: DEFERRED_PENDING,
            policy_id: event.policy_id,
            tgid: event.pid,
            pad: 0,
        };
        if !map.insert_new(&event.pid, &request).map_err(queue_failed)? {
            return Err(queue_failed("a request for this process id is waiting"));
        }
        let mut event = event.clone();
        event.signal_outcome = Some(SignalOutcome::Requested);
        self.waiting.insert(event.pid, Waiting { event, request });
        Ok(Queued::Requested)
    }

    /// Takes the requests with a result and removes them from the map.
    pub(crate) fn collect(&mut self, now: u64) -> Vec<Finished> {
        let mut finished = std::mem::take(&mut self.finished);
        let Some(map) = self.map.as_mut() else {
            return finished;
        };
        self.waiting.retain(|pid, waiting| {
            let Ok(found) = map.get(pid) else {
                return true;
            };
            let record = found.unwrap_or(waiting.request);
            if !done(&record, now) {
                return true;
            }
            finished.push(finish(std::mem::take(&mut waiting.event), &record));
            if let Err(error) = map.remove(pid) {
                tracing::warn!("remove deferred signal of pid {pid}: {error}");
            }
            false
        });
        finished
    }
}

fn queue_failed(error: impl std::fmt::Display) -> KillFailure {
    KillFailure::failed(format!("queue deferred signal: {error}"))
}

#[cfg(test)]
mod tests;

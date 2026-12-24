//! The perf reader thread and the periodic jobs.

use std::{
    cell::Cell,
    io,
    sync::Arc,
    thread::{self, JoinHandle},
    time::Duration,
};

use tokio::{runtime::Handle, time::MissedTickBehavior};
use tokio_util::{sync::CancellationToken, task::TaskTracker};
use wafio_host_bpf::{PerfReader, ReadError, Stop};

use crate::{StopError, clock::Now, events::EventStore};

/// How long the reader lets records gather after a drain, so that a flood does not wake it for each of them.
const LINGER: Duration = Duration::from_millis(2);
/// A drain this large means more is waiting, and the reader goes on at once.
const DRAIN_CAP: usize = 1024;

/// The work behind a firewall that is up, which [`Firewall::take_down`](crate::Firewall::take_down) ends.
pub(crate) struct Background {
    reader: Option<JoinHandle<()>>,
    stop: Stop,
    jobs: TaskTracker,
    cancel: CancellationToken,
}

impl Background {
    pub(crate) fn new() -> io::Result<Self> {
        Ok(Self {
            reader: None,
            stop: Stop::new()?,
            jobs: TaskTracker::new(),
            cancel: CancellationToken::new(),
        })
    }

    pub(crate) fn read_events(
        &mut self,
        events: PerfReader,
        store: Arc<EventStore>,
    ) -> io::Result<()> {
        let stop = self.stop.clone();
        let reader = move || {
            let drained = Cell::new(0);
            let linger = || {
                if drained.replace(0) >= DRAIN_CAP {
                    Duration::ZERO
                } else {
                    LINGER
                }
            };
            let mut record = |bytes: &[u8]| {
                drained.set(drained.get() + 1);
                store.record(bytes, Now::read());
            };
            let mut lost = |samples| store.lost(samples);
            report_end(events.run(&stop, &linger, &mut record, &mut lost), &store);
        };
        let thread = thread::Builder::new().name("fw-events".to_owned());
        self.reader = Some(thread.spawn(reader)?);
        Ok(())
    }

    /// Runs `job` now and then every `period`, on a blocking thread, with the number of the run. Needs a runtime.
    pub(crate) fn every(&self, period: Duration, job: impl Fn(u64) + Clone + Send + 'static) {
        let cancel = self.cancel.clone();
        self.jobs.spawn_on(
            async move {
                let mut ticks = tokio::time::interval(period);
                ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
                for run in 1.. {
                    tokio::select! {
                        () = cancel.cancelled() => return,
                        _ = ticks.tick() => {}
                    }
                    let job = job.clone();
                    if let Err(error) = tokio::task::spawn_blocking(move || job(run)).await {
                        tracing::error!("firewall job failed: {error}");
                    }
                }
            },
            &Handle::current(),
        );
    }

    /// Ends the reader and waits for the jobs. Call from a blocking thread of the runtime.
    pub(crate) fn stop(mut self) -> Result<(), StopError> {
        self.cancel.cancel();
        self.stop.stop();
        let reader = self.reader.take().map_or(Ok(()), JoinHandle::join);
        self.jobs.close();
        Handle::current().block_on(self.jobs.wait());
        reader.map_err(|_| StopError::Reader)
    }
}

/// The firewall filters on without its reader, so the status has to say that no event will come.
pub(crate) fn report_end(ended: Result<(), ReadError>, store: &EventStore) {
    if let Err(error) = ended {
        tracing::warn!("perf reader: {error}");
        store.end(error);
    }
}

/// A firewall that goes without a take-down ends the work all the same.
impl Drop for Background {
    fn drop(&mut self) {
        self.cancel.cancel();
        self.stop.stop();
    }
}

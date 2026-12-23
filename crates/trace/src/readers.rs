//! The threads that read the rings.

use std::{
    fmt::Display,
    io,
    sync::{Arc, atomic::Ordering, mpsc},
    thread::{self, JoinHandle},
    time::Duration,
};

use tracing::error;
use wafio_host_bpf::{RingReader, Stop, TraceLinks};

use crate::{
    StartError, StopError, boot::Boot, decode::Decoder, jobs, paths::Proc, pipeline::Pipeline,
};

/// How long the shared ring rests after a drain, so that a burst costs one wake-up and not one for each event.
const LINGER: Duration = Duration::from_millis(2);
const SHARED: &str = "trace-ring";
const PRIORITY: &str = "trace-prio";
const JOBS: &str = "trace-jobs";

#[cfg(test)]
mod tests;

/// A chain that can end in a denial needs each event at once.
fn ring_wait(chains_can_arm: bool, enforcer_can_arm: bool) -> Duration {
    if chains_can_arm && enforcer_can_arm {
        Duration::ZERO
    } else {
        LINGER
    }
}

/// The body of a ring thread. A ring that cannot be read ends it, and the status says that tracing does not run.
fn read_ring<E: Display>(name: &str, pipeline: &Pipeline, read: impl FnOnce() -> Result<(), E>) {
    if let Err(error) = read() {
        pipeline.running.store(false, Ordering::Relaxed);
        error!("[trace] ringbuf read error, {name} ends: {error}");
    }
}

/// Held by the caller, so that only [`TraceRuntime::stop`](crate::TraceRuntime::stop) can end the threads.
pub struct Readers {
    stop: Stop,
    /// Dropping it ends the periodic work.
    jobs_stop: mpsc::Sender<()>,
    threads: Vec<(&'static str, JoinHandle<()>)>,
    links: TraceLinks,
}

impl Readers {
    /// One thread for each ring and one for the periodic work. A thread that cannot start stops those before it.
    pub(crate) fn spawn(
        pipeline: &Arc<Pipeline>,
        links: TraceLinks,
        (shared, priority): (RingReader, Option<RingReader>),
        boot: &Boot,
    ) -> Result<Self, StartError> {
        let (jobs_stop, stopped) = mpsc::channel();
        let mut readers = Self {
            stop: Stop::new()?,
            jobs_stop,
            threads: Vec::with_capacity(3),
            links,
        };
        let started = (|| {
            let shared_linger = |pipeline: &Pipeline| {
                ring_wait(pipeline.chains.can_arm(), pipeline.enforcer.can_arm())
            };
            readers.read(SHARED, shared, pipeline, boot, shared_linger)?;
            if let Some(priority) = priority {
                readers.read(PRIORITY, priority, pipeline, boot, |_| Duration::ZERO)?;
            }
            let pipeline = Arc::clone(pipeline);
            let prefix = boot.id_prefix.clone();
            let thread = thread::Builder::new().name(JOBS.into());
            let jobs =
                thread.spawn(move || jobs::run(&pipeline, &prefix, &stopped, jobs::LOSS_CHECK))?;
            readers.threads.push((JOBS, jobs));
            Ok::<_, io::Error>(())
        })();
        match started {
            Ok(()) => Ok(readers),
            Err(error) => {
                let _ = readers.stop();
                Err(error.into())
            }
        }
    }

    fn read(
        &mut self,
        name: &'static str,
        ring: RingReader,
        pipeline: &Arc<Pipeline>,
        boot: &Boot,
        linger: impl Fn(&Pipeline) -> Duration + Send + 'static,
    ) -> io::Result<()> {
        let pipeline = Arc::clone(pipeline);
        let decoder = Decoder::new(boot.offset_ns, boot.id_prefix.clone(), Box::new(Proc));
        let stop = self.stop.clone();
        let thread = thread::Builder::new().name(name.into()).spawn(move || {
            read_ring(name, &pipeline, || {
                ring.run(&stop, &|| linger(&pipeline), &mut |record| {
                    pipeline.ingest(&decoder, record);
                })
            });
        })?;
        self.threads.push((name, thread));
        Ok(())
    }

    /// A thread ended by itself, so part of the tracing is gone. The binary polls this and exits, to be restarted.
    pub fn failed(&self) -> bool {
        self.threads.iter().any(|(_, thread)| thread.is_finished())
    }

    /// Ends the threads, waits for them, and detaches the programs.
    pub(crate) fn stop(self) -> Result<(), StopError> {
        self.stop.stop();
        drop(self.jobs_stop);
        let mut result = Ok(());
        for (name, thread) in self.threads {
            if thread.join().is_err() {
                result = Err(StopError::Reader(name));
            }
        }
        drop(self.links);
        result
    }
}

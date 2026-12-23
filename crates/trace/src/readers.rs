//! The threads that read the rings.

use std::{
    io,
    sync::{Arc, mpsc},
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
                let armed = pipeline.chains.can_arm() && pipeline.enforcer.can_arm();
                if armed { Duration::ZERO } else { LINGER }
            };
            readers.read(SHARED, shared, pipeline, boot, shared_linger)?;
            if let Some(priority) = priority {
                readers.read(PRIORITY, priority, pipeline, boot, |_| Duration::ZERO)?;
            }
            let pipeline = Arc::clone(pipeline);
            let prefix = boot.id_prefix.clone();
            let thread = thread::Builder::new().name(JOBS.into());
            let jobs = thread.spawn(move || jobs::run(&pipeline, &prefix, &stopped))?;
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
            let read = ring.run(&stop, &|| linger(&pipeline), &mut |record| {
                pipeline.ingest(&decoder, record);
            });
            if let Err(error) = read {
                error!("[trace] ringbuf read error, {name} ends: {error}");
            }
        })?;
        self.threads.push((name, thread));
        Ok(())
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

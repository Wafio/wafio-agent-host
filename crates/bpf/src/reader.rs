//! Blocking readers of the BPF ring buffers and of the per-CPU perf buffers.

#[cfg(test)]
mod tests;

use std::{
    io,
    mem::MaybeUninit,
    os::fd::{AsFd, BorrowedFd, OwnedFd},
    sync::Arc,
    time::Duration,
};

use aya::{
    maps::{
        MapData, RingBuf,
        perf::{PerfBufferError, PerfEvent, PerfEventArray, PerfEventArrayBuffer},
    },
    util::online_cpus,
};
use rustix::{
    event::{EventfdFlags, PollFd, PollFlags, Timespec, epoll, eventfd, poll},
    io::Errno,
};

use crate::{MapError, ReadError, loader::chain};

/// Records handed over between two looks at the stop, so a producer that never pauses cannot keep a reader alive.
const DRAIN_LIMIT: usize = 1024;

/// The data pages of the perf buffer of each CPU.
const PERF_PAGES: usize = 128;

const PERF_MAP: &str = "wafio_events";

/// Ends the readers that hold a clone of it.
#[derive(Clone, Debug)]
pub struct Stop {
    event: Arc<OwnedFd>,
}

impl Stop {
    pub fn new() -> io::Result<Self> {
        let event = eventfd(0, EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK)?;
        Ok(Self {
            event: Arc::new(event),
        })
    }

    pub fn stop(&self) {
        // Nothing reads the counter, so it stays up for every reader. A write fails only on a counter that is full,
        // and that one is up already.
        let _ = rustix::io::write(&*self.event, &1_u64.to_ne_bytes());
    }

    /// Sleeps for `time`, less when stopped, and says whether it is stopped.
    fn sleep(&self, time: Duration) -> Result<bool, ReadError> {
        let timeout =
            Timespec::try_from(time).map_err(|error| poll_error(io::Error::other(error)))?;
        let mut event = [PollFd::new(&*self.event, PollFlags::IN)];
        match poll(&mut event, Some(&timeout)) {
            Ok(ready) => Ok(ready > 0),
            Err(Errno::INTR) => Ok(false),
            Err(error) => Err(poll_error(error.into())),
        }
    }
}

fn poll_error(error: io::Error) -> ReadError {
    ReadError::Poll(error)
}

/// Sleeps until one of the descriptors has data, or the stop.
struct Wait {
    epoll: OwnedFd,
}

impl Wait {
    fn new(stop: &Stop) -> Result<Self, ReadError> {
        let epoll =
            epoll::create(epoll::CreateFlags::CLOEXEC).map_err(|error| poll_error(error.into()))?;
        let wait = Self { epoll };
        wait.add(stop.event.as_fd()).map_err(poll_error)?;
        Ok(wait)
    }

    fn add(&self, source: BorrowedFd<'_>) -> io::Result<()> {
        let data = epoll::EventData::new_u64(0);
        Ok(epoll::add(
            &self.epoll,
            source,
            data,
            epoll::EventFlags::IN,
        )?)
    }

    fn wait(&self) -> Result<(), ReadError> {
        let mut events = [MaybeUninit::<epoll::Event>::uninit(); 8];
        match epoll::wait(&self.epoll, &mut events, None) {
            Ok(_) | Err(Errno::INTR) => Ok(()),
            Err(error) => Err(poll_error(error.into())),
        }
    }
}

/// Drains until the stop. `drain` hands over what is waiting and returns how much that was.
fn pump(
    stop: &Stop,
    linger: &dyn Fn() -> Duration,
    mut wait: impl FnMut() -> Result<(), ReadError>,
    mut drain: impl FnMut() -> usize,
) -> Result<(), ReadError> {
    while !stop.sleep(Duration::ZERO)? {
        match drain() {
            0 => wait()?,
            count if count < DRAIN_LIMIT => {
                stop.sleep(linger())?;
            }
            // More is waiting.
            _ => {}
        }
    }
    Ok(())
}

pub struct RingReader {
    ring: RingBuf<MapData>,
}

impl RingReader {
    pub(crate) fn open(map: aya::maps::Map, name: &'static str) -> Result<Self, MapError> {
        let ring = RingBuf::try_from(map).map_err(|error| MapError::Layout {
            name,
            reason: chain(&error),
        })?;
        Ok(Self { ring })
    }

    /// Hands every record to `on_record` until `stop`. After a drain it waits `linger`, asked anew each time, before
    /// it polls again: records that arrive in that time cost no wake-up.
    pub fn run(
        self,
        stop: &Stop,
        linger: &dyn Fn() -> Duration,
        on_record: &mut dyn FnMut(&[u8]),
    ) -> Result<(), ReadError> {
        let mut ring = self.ring;
        let wait = Wait::new(stop)?;
        wait.add(ring.as_fd()).map_err(poll_error)?;
        pump(
            stop,
            linger,
            || wait.wait(),
            || {
                let mut count = 0;
                while count < DRAIN_LIMIT {
                    let Some(record) = ring.next() else { break };
                    on_record(&record);
                    count += 1;
                }
                count
            },
        )
    }
}

pub struct PerfReader {
    /// The kernel drops the entries of the array when the handle that set them closes.
    array: PerfEventArray<MapData>,
    buffers: Vec<(u32, PerfEventArrayBuffer)>,
}

impl PerfReader {
    /// One buffer per online CPU. A CPU that comes online later has none.
    pub(crate) fn open(map: aya::maps::Map) -> Result<Self, MapError> {
        let layout = |reason| MapError::Layout {
            name: PERF_MAP,
            reason,
        };
        let mut array = PerfEventArray::try_from(map).map_err(|error| layout(chain(&error)))?;
        let cpus = online_cpus()
            .map_err(|(path, error)| io::Error::new(error.kind(), format!("{path}: {error}")))?;
        let mut buffers = Vec::with_capacity(cpus.len());
        for cpu in cpus {
            let failed = |reason: String| layout(format!("perf buffer of CPU {cpu}: {reason}"));
            let opened = PerfEventArrayBuffer::open(cpu, PERF_PAGES);
            let Some(buffer) = unless_offline(opened).map_err(|error| failed(chain(&error)))?
            else {
                continue;
            };
            array
                .set(cpu, &buffer)
                .map_err(|error| failed(chain(&error)))?;
            buffers.push((cpu, buffer));
        }
        Ok(Self { array, buffers })
    }

    /// As [`RingReader::run`]. `on_lost` gets the number of samples the kernel dropped.
    pub fn run(
        self,
        stop: &Stop,
        linger: &dyn Fn() -> Duration,
        on_record: &mut dyn FnMut(&[u8]),
        on_lost: &mut dyn FnMut(u64),
    ) -> Result<(), ReadError> {
        let Self {
            array: _array,
            mut buffers,
        } = self;
        let wait = Wait::new(stop)?;
        for (cpu, buffer) in &buffers {
            wait.add(buffer.as_fd())
                .map_err(|source| ReadError::Perf { cpu: *cpu, source })?;
        }
        let mut joined = Vec::new();
        pump(
            stop,
            linger,
            || wait.wait(),
            || {
                let mut count = 0;
                for (_, buffer) in &mut buffers {
                    buffer.for_each(|event| {
                        count += 1;
                        match event {
                            PerfEvent::Sample { head, tail } => {
                                on_record(whole(head, tail, &mut joined));
                            }
                            PerfEvent::Lost { count } => on_lost(count),
                        }
                    });
                }
                count
            },
        )
    }
}

/// `None` for a CPU that went offline after it was listed.
fn unless_offline<T>(opened: Result<T, PerfBufferError>) -> Result<Option<T>, PerfBufferError> {
    match opened {
        Err(PerfBufferError::OpenError { io_error })
            if io_error.raw_os_error() == Some(Errno::NODEV.raw_os_error()) =>
        {
            Ok(None)
        }
        other => other.map(Some),
    }
}

/// A sample that wraps around the end of its buffer arrives in two parts.
fn whole<'a>(head: &'a [u8], tail: &[u8], joined: &'a mut Vec<u8>) -> &'a [u8] {
    if tail.is_empty() {
        return head;
    }
    joined.clear();
    joined.extend_from_slice(head);
    joined.extend_from_slice(tail);
    joined
}

const _: () = {
    const fn shared<T: Send + Sync>() {}
    const fn sent<T: Send>() {}
    shared::<Stop>();
    sent::<RingReader>();
    sent::<PerfReader>();
};

//! Blocking readers of the BPF ring buffers and of the per-CPU perf buffers.

#![allow(
    unused_variables,
    dead_code,
    reason = "stub: remove with the first real body"
)]

use std::{io, os::fd::OwnedFd, sync::Arc, time::Duration};

use aya::maps::{MapData, RingBuf, perf::PerfEventArrayBuffer};

use crate::ReadError;

/// Ends the readers that hold a clone of it.
#[derive(Clone, Debug)]
pub struct Stop {
    event: Arc<OwnedFd>,
}

impl Stop {
    pub fn new() -> io::Result<Self> {
        todo!()
    }

    pub fn stop(&self) {
        todo!()
    }
}

pub struct RingReader {
    ring: RingBuf<MapData>,
}

impl RingReader {
    /// Hands every record to `on_record` until `stop`. After a drain it waits `linger`, asked anew each time, before
    /// it polls again: records that arrive in that time cost no wake-up.
    pub fn run(
        self,
        stop: &Stop,
        linger: &dyn Fn() -> Duration,
        on_record: &mut dyn FnMut(&[u8]),
    ) -> Result<(), ReadError> {
        todo!()
    }
}

pub struct PerfReader {
    buffers: Vec<PerfEventArrayBuffer>,
}

impl PerfReader {
    /// As [`RingReader::run`]. `on_lost` gets the number of samples the kernel dropped.
    pub fn run(
        self,
        stop: &Stop,
        linger: &dyn Fn() -> Duration,
        on_record: &mut dyn FnMut(&[u8]),
        on_lost: &mut dyn FnMut(u64),
    ) -> Result<(), ReadError> {
        todo!()
    }
}

const _: () = {
    const fn shared<T: Send + Sync>() {}
    const fn sent<T: Send>() {}
    shared::<Stop>();
    sent::<RingReader>();
    sent::<PerfReader>();
};

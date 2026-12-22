//! The threads that read the rings.

#![allow(
    unused_variables,
    dead_code,
    reason = "stub: remove with the first real body"
)]

use std::thread::JoinHandle;

use wafio_host_bpf::{Stop, TraceLinks};

/// Held by the caller, so that only [`TraceRuntime::stop`](crate::TraceRuntime::stop) can end the threads.
pub struct Readers {
    shared: JoinHandle<()>,
    priority: Option<JoinHandle<()>>,
    stop: Stop,
    links: TraceLinks,
}

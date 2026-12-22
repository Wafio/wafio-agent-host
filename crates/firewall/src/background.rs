//! The perf reader thread and the periodic jobs.

#![allow(
    unused_variables,
    dead_code,
    reason = "stub: remove with the first real body"
)]

use std::thread::JoinHandle;

use wafio_host_bpf::Stop;

/// Held by the caller, so that only [`Firewall::stop`](crate::Firewall::stop) can end the work behind the handles.
pub struct Background {
    reader: Option<JoinHandle<()>>,
    stop: Stop,
    jobs: tokio_util::task::TaskTracker,
    cancel: tokio_util::sync::CancellationToken,
}

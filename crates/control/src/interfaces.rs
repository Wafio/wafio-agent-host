//! The rest of the agent as the stream sees it. The binary implements these over the running parts.

use std::{net::SocketAddr, sync::Arc};

use wafio_host_model::Refusal;
use wafio_host_trace_rules::StreamFilter;

use crate::{BatchCounts, FastBatch, SlowBatch};

pub trait TelemetrySource: Send + Sync {
    /// Takes at most `limit` events of each kind from the send queues, with the forward report. `metrics` adds the counters.
    /// The stream decides when: every second, every 30 seconds while nobody watches, never in the last batch.
    fn fill_fast(&self, batch: &mut FastBatch, limit: usize, metrics: bool);
    /// `snapshots` adds the connections and the bandwidth, which only a watched dashboard needs. The trace counters go
    /// with every slow part: the dashboard keeps the last ones. Every list must be capped: the slow part is never split.
    fn fill_slow(&self, batch: &mut SlowBatch, snapshots: bool);
    /// Something waits that should not wait for the next tick.
    fn urgent(&self) -> bool;
    fn full_batch_waiting(&self) -> bool;
    /// These events were taken and will never arrive.
    fn note_lost(&self, counts: &BatchCounts);
    /// Before the last batch: send enforcement rows whose kill has no result yet.
    fn release_outcome_hold(&self);
}

/// The calls block: the stream makes them off its own tasks.
pub trait BundleSink: Send + Sync {
    fn apply(&self, command_id: &str, generation: i64, body: &[u8]) -> Result<(), Refusal>;
    fn kill_chains(&self, body: &[u8]);
    /// Called with [`StreamFilter::Off`] when a stream ends, and before the last batch of a stop, then for each filter a
    /// stream carries.
    fn forward_filter(&self, filter: StreamFilter);
    /// The report about the policy in force, as JSON.
    fn policy_source(&self) -> Vec<u8>;
    /// Returns the endpoints pinned; the stream dials only these. Empty input returns those pinned before; an empty result
    /// means no pass-through, and the stream dials what the name resolves to.
    fn pin_control_plane(&self, endpoints: &[SocketAddr]) -> Vec<SocketAddr>;
    /// Saves the control plane's addresses for the next start, the one it answered on first. Returns those saved; empty
    /// input returns those saved before.
    fn save_control_plane(&self, verified: &[SocketAddr]) -> Vec<SocketAddr>;
}

/// Makes a blocking call off the stream's tasks; `None` if it panicked.
pub(crate) async fn off_task<P: Send + Sync + ?Sized + 'static, T: Send + 'static>(
    part: &Arc<P>,
    call: impl FnOnce(&P) -> T + Send + 'static,
) -> Option<T> {
    let part = part.clone();
    let done = tokio::task::spawn_blocking(move || call(part.as_ref()));
    done.await.ok()
}

/// JSON the control plane shows about the host. The calls block: the stream makes them off its own tasks.
pub trait HostReport: Send + Sync {
    fn host_info(&self) -> Vec<u8>;
    /// The data files, such as the country database: a map from component to `path`, `exists`, `size_bytes` and
    /// `modified_at`.
    fn security_data(&self) -> Vec<u8>;
}

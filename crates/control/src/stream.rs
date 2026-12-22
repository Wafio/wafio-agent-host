//! Connects, says hello, runs the loops of one stream, and starts over when it ends.

#![allow(
    unused_variables,
    dead_code,
    reason = "stub: remove with the first real body"
)]

use std::sync::Arc;

use tokio_util::sync::CancellationToken;

use crate::{BundleSink, HostReport, Link, SetupError, StreamSettings, TelemetrySource};

/// What the agent announces in its hello.
pub const FEATURES: &[&str] = &[
    "telemetry_demand",
    "trace_forward_filter",
    "correlation_enforcement",
    "telemetry_proto",
];

/// Runs until `stop`, then sends the last batch and waits a few seconds for its receipt.
pub async fn run(
    settings: StreamSettings,
    source: Arc<dyn TelemetrySource>,
    sink: Arc<dyn BundleSink>,
    report: Arc<dyn HostReport>,
    link: Link,
    stop: CancellationToken,
) -> Result<(), SetupError> {
    todo!()
}

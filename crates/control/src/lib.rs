//! The link to the control plane: one gRPC stream that sends telemetry and receives bundles.
//! It knows the agent only through [`TelemetrySource`], [`BundleSink`] and [`HostReport`].

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

mod backoff;
mod batch;
mod demand;
mod dial;
mod endpoint;
mod error;
mod host_info;
mod interfaces;
mod link;
mod receive;
mod retention;
mod rule_stats;
mod send;
mod settings;
mod stream;
#[cfg(test)]
mod tests;
mod tls;
mod wire;

pub use batch::{BatchCounts, FastBatch, SlowBatch, TraceRecord};
pub use endpoint::control_plane_endpoints;
pub use error::SetupError;
pub use host_info::HostInfo;
pub use interfaces::{BundleSink, HostReport, TelemetrySource};
pub use link::{Compression, DeliveryStats, Link};
pub use settings::{StreamSettings, TlsFiles};
pub use stream::{FEATURES, run};

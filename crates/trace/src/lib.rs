//! The runtime event pipeline: from the kernel's rings through the policies to the stores and the send queue.
//!
//! A reader thread never waits for the network: a full queue drops events by class and counts them.

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

mod chains;
mod config;
mod decode;
mod describe;
mod error;
mod forward;
mod loss;
mod map_usage;
mod open_results;
mod paths;
mod queue;
mod readers;
mod recent;
mod runtime;
mod settings;
mod stats;
mod status;

pub use error::{ConfigError, StartError, StopError};
pub use queue::QueuedEvent;
pub use readers::Readers;
pub use recent::{RecentPage, RecentQuery};
pub use runtime::TraceRuntime;
pub use settings::TraceSettings;
pub use stats::TraceStats;
pub use status::TraceStatus;

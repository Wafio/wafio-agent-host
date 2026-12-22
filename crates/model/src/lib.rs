//! Data the agent shares with the control plane, and the checks both sides run on it.
//!
//! No I/O, no threads, no clock: a check that depends on the time takes it as a value.

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

pub mod firewall;
pub mod ip;
mod map_sizing;
mod recent;
mod refusal;
mod timestamp;
pub mod trace;
mod wire;

pub use map_sizing::{FullNote, FullTracker, MapCapacity, MapSizing};
pub use recent::{RecentPage, RecentRing};
pub use refusal::Refusal;
pub use timestamp::{ParseTimestampError, Timestamp};

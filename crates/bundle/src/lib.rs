//! Applies a host bundle as one transaction over the firewall, the trace config and the policies.
//!
//! A failed part puts all three back. The last good firewall state survives a restart on disk.

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

mod bundles;
mod generations;
mod last_good;
mod policy_source;
mod record;
mod relax;
mod restore;
mod sections;
mod targets;
mod transaction;

pub use bundles::{Bundles, RestoreOutcome};
pub use last_good::{LastGood, LastGoodError, LastGoodPaths};
pub use policy_source::{PolicyOrigin, PolicySource};
pub use targets::{FirewallTarget, PolicyTarget, TargetError, TraceConfigTarget};

#[cfg(test)]
mod tests;

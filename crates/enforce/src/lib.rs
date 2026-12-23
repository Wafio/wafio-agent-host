//! Matches runtime policies in the agent, tells the kernel which ones it enforces, and ends processes.

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

mod chains;
mod checks;
mod clock;
mod deferred;
mod enforcer;
mod error;
mod fold;
mod kernel_rules;
mod kill;
mod log;
mod lsm;
mod matcher;
mod names;
mod outcomes;
mod routes;
mod settings;
mod signals;
mod status;

pub use enforcer::Enforcer;
pub use error::ReplaceError;
pub use settings::EnforceSettings;
pub use signals::{KillOutcome, PidfdSignals, Signals};
pub use status::{EnforceStatus, LsmState, ReplaceReport};

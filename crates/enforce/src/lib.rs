//! Matches runtime policies in the agent, tells the kernel which ones it enforces, and ends processes.

#![forbid(unsafe_code)]

mod chains;
mod deferred;
mod enforcer;
mod error;
mod kernel_rules;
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

use thiserror::Error;

use crate::firewall::GuardCode;

/// Why a host bundle was not applied; the text goes to the control plane.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum Refusal {
    /// Nothing was changed: the bundle is malformed, stale, or needs a part of the agent that does not run.
    #[error("{0}")]
    Bundle(String),
    /// A check refused the firewall state before any map changed. Without a code the text says `STATE_INVALID`.
    #[error("apply refused ({}): {reason}; the previous firewall policy stays in force", code.map_or("STATE_INVALID", GuardCode::as_str))]
    State {
        code: Option<GuardCode>,
        reason: String,
    },
    /// A write failed and the state before it is back.
    #[error("{0}")]
    RolledBack(String),
    #[error("apply failed: {cause}; rollback failed, state degraded: {rollback}")]
    Degraded { cause: String, rollback: String },
}

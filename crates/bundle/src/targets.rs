//! The three owners a bundle writes to. The binary implements them over the running agent.

use std::net::SocketAddr;

use thiserror::Error;
use wafio_host_model::{
    firewall::{ApplyReport, DesiredState, FirewallSnapshot, GuardCode},
    trace::{EnforcementPolicy, TraceConfig},
};

#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum TargetError {
    /// The part did not start.
    #[error("{0} is not running")]
    NotRunning(&'static str),
    /// Refused before anything changed.
    #[error("{reason}")]
    Refused {
        code: Option<GuardCode>,
        reason: String,
    },
    /// Some of it may be written.
    #[error("{0}")]
    Failed(String),
}

pub trait FirewallTarget: Send + Sync {
    fn snapshot(&self) -> Result<FirewallSnapshot, TargetError>;
    fn restore(&self, snapshot: FirewallSnapshot) -> Result<(), TargetError>;
    fn apply_state(&self, state: &DesiredState) -> Result<ApplyReport, TargetError>;
    /// Returns the endpoints pinned: none when the object lacks the map.
    fn pin_control_plane(&self, endpoints: &[SocketAddr]) -> Result<Vec<SocketAddr>, TargetError>;
}

pub trait TraceConfigTarget: Send + Sync {
    fn config(&self) -> TraceConfig;
    fn set_config(&self, config: TraceConfig) -> Result<(), TargetError>;
}

pub trait PolicyTarget: Send + Sync {
    /// Whether the tracer started.
    fn running(&self) -> bool;
    fn policies(&self) -> Vec<EnforcementPolicy>;
    fn replace(&self, policies: Vec<EnforcementPolicy>) -> Result<(), TargetError>;
}

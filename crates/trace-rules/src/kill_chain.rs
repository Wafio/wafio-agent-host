//! Chains of events whose completion kills the process.

#![allow(
    unused_variables,
    dead_code,
    reason = "stub: remove with the first real body"
)]

use std::time::Duration;

use thiserror::Error;
use wafio_host_model::trace::TraceEvent;

/// One enabled chain.
#[derive(Clone, Debug)]
pub struct KillChain {
    id: String,
    name: String,
    max_span: Duration,
}

#[derive(Clone, Debug, Default)]
pub struct KillChains {
    pub chains: Vec<KillChain>,
    /// Chains of the message left out: this agent does not know a part of them.
    pub dropped: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum ChainError {
    #[error("invalid correlation enforcement message")]
    Invalid,
}

pub fn parse_kill_chains(message: &[u8]) -> Result<KillChains, ChainError> {
    todo!()
}

impl KillChain {
    pub fn id(&self) -> &str {
        &self.id
    }

    /// The name, or the id of a chain without one.
    pub fn label(&self) -> &str {
        if self.name.is_empty() {
            &self.id
        } else {
            &self.name
        }
    }

    /// Whether the event meets a stage as it is, unclassified. Any other event skips the tracker.
    pub fn concerns(&self, event: &TraceEvent) -> bool {
        todo!()
    }

    /// Whether the last stage is one the kernel can deny before it takes effect.
    pub fn can_arm(&self) -> bool {
        todo!()
    }
}

//! What the control plane does with a runtime event, run on the host: classification, detection rules, kill chains.
//!
//! Any local process shapes the strings read here, so no code path may panic.

#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(
        clippy::arithmetic_side_effects,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::unwrap_used
    )
)]

mod chain_event;
mod classify;
mod condition;
mod file_tiers;
mod forward_filter;
mod kill_chain;
mod rules;
mod tracker;

pub use chain_event::ChainEvent;
pub use classify::{Classification, classify};
pub use forward_filter::{
    FORWARD_REVISION, FilterError, FilterState, ForwardFilter, ForwardReport, StreamFilter, Verdict,
};
pub use kill_chain::{ChainError, KillChain, KillChains, parse_kill_chains};
pub use tracker::{ArmRequest, ChainStep, ChainTracker, Completion, Entity, EntityKey};

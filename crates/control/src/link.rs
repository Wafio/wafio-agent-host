//! The state of the link, for the metrics and for the batches that report it.

#![allow(
    unused_variables,
    dead_code,
    reason = "stub: remove with the first real body"
)]

use std::sync::{Arc, Mutex};

use serde::Serialize;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Compression {
    #[default]
    None,
    Gzip,
}

/// How the batches fare since the start.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct DeliveryStats {
    pub pending_batches: usize,
    pub pending_bytes: usize,
    #[serde(rename = "process_accepted_batches")]
    pub accepted_batches: u64,
    pub dropped_batches: u64,
    pub dropped_events: u64,
    pub persisted_acknowledgements: bool,
    pub resent_batches: u64,
    #[serde(skip_serializing_if = "is_zero")]
    pub padded_batches: u64,
    pub compression: Compression,
}

/// Clones share the state.
#[derive(Clone, Default)]
pub struct Link {
    state: Arc<Mutex<State>>,
}

#[derive(Default)]
struct State {
    connected: bool,
    send_failures: u64,
    delivery: DeliveryStats,
}

impl Link {
    pub fn connected(&self) -> bool {
        todo!()
    }

    pub fn send_failures(&self) -> u64 {
        todo!()
    }

    pub fn delivery(&self) -> DeliveryStats {
        todo!()
    }
}

fn is_zero(count: &u64) -> bool {
    *count == 0
}

const _: () = {
    const fn shared<T: Send + Sync>() {}
    shared::<Link>();
};

//! The state of the link, for the metrics and for the batches that report it.

use std::{
    collections::VecDeque,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use serde::Serialize;

use crate::{FastBatch, retention::Retention};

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
    /// Reported while the stream sends gzip.
    #[serde(skip_serializing_if = "is_zero")]
    pub padded_batches: u64,
    pub compression: Compression,
}

/// Clones share the state.
#[derive(Clone, Default)]
pub struct Link {
    state: Arc<Mutex<State>>,
}

/// Retention outlives a stream: what one could not deliver goes on the next.
#[derive(Default)]
pub(crate) struct State {
    pub connected: bool,
    pub send_failures: u64,
    pub padded_batches: u64,
    pub compression: Compression,
    pub retention: Retention,
    /// Drained events the retention has no room for yet: shared events cost less to hold than their JSON.
    pub deferred: VecDeque<FastBatch>,
}

impl Link {
    pub fn connected(&self) -> bool {
        self.state().connected
    }

    pub fn send_failures(&self) -> u64 {
        self.state().send_failures
    }

    pub fn delivery(&self) -> DeliveryStats {
        let state = self.state();
        let mut delivery = state.retention.stats();
        delivery.compression = state.compression;
        if state.compression == Compression::Gzip {
            delivery.padded_batches = state.padded_batches;
        }
        delivery
    }

    pub(crate) fn state(&self) -> MutexGuard<'_, State> {
        // Every update leaves the counters consistent, so a poisoned lock is still usable.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn is_zero(count: &u64) -> bool {
    *count == 0
}

const _: () = {
    const fn shared<T: Send + Sync>() {}
    shared::<Link>();
};

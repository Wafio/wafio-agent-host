//! How far each process or cgroup has come in each kill chain. The number of entities is bounded.

#![allow(
    unused_variables,
    dead_code,
    reason = "stub: remove with the first real body"
)]

use std::{collections::HashMap, time::Duration};

use wafio_host_model::Timestamp;

use crate::{ChainEvent, KillChain};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Entity {
    /// The start time tells a process from a later one with the same id.
    Process {
        pid: u32,
        start_ns: u64,
    },
    Cgroup(u64),
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct EntityKey {
    pub chain_id: String,
    pub entity: Entity,
}

/// The chain stands one step before its end: deny that step to the entity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArmRequest {
    pub key: EntityKey,
    /// The kinds of events that would complete the chain.
    pub event_names: Vec<String>,
    /// Only a public destination completes it.
    pub public_only: bool,
    pub within: Duration,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Completion {
    pub key: EntityKey,
    pub label: String,
}

/// What an event did to one chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChainStep {
    Arm(ArmRequest),
    /// The chain moved on or started again, so an arm of it no longer fits.
    Disarm(EntityKey),
    Complete(Completion),
}

pub struct ChainTracker {
    chains: Vec<KillChain>,
    progress: HashMap<EntityKey, Progress>,
}

#[derive(Clone, Copy, Debug)]
enum Progress {
    Open {
        stage: usize,
        since: Timestamp,
    },
    /// Completed; the entity cannot start the chain again before then.
    Cooling {
        until: Timestamp,
    },
}

impl ChainTracker {
    pub fn new(chains: Vec<KillChain>) -> Self {
        todo!()
    }

    pub fn chains(&self) -> &[KillChain] {
        &self.chains
    }

    /// One step for each chain the event moved.
    pub fn observe(&mut self, event: &ChainEvent<'_>) -> Vec<ChainStep> {
        todo!()
    }
}

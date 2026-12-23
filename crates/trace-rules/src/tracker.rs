//! How far each process or cgroup has come in each kill chain. The number of entities is bounded.

use std::{
    collections::HashMap,
    hash::{BuildHasher, RandomState},
    time::Duration,
};

use wafio_host_model::Timestamp;

use crate::{ChainEvent, KillChain, kill_chain::Scope};

/// Progress that stood still this much longer than its chain's span is dropped.
const STATE_TTL: Duration = Duration::from_secs(600);
/// How often, by the clock of the events, stale progress is looked for.
const SWEEP_EVERY: Duration = Duration::from_secs(60);
const MAX_ENTITIES_PER_CHAIN: usize = 100_000;
/// Over all chains, so that a flood of processes cannot cost the sum of the limits of 64 chains.
const MAX_ENTITIES: usize = 262_144;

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
    /// Counted from the time of the event that asked for the arm.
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

#[derive(Debug)]
pub struct ChainTracker {
    chains: Vec<KillChain>,
    /// One map for each chain, in their order.
    progress: Vec<HashMap<Entity, Progress>>,
    swept: Timestamp,
    limits: Limits,
    evicted: u64,
}

#[derive(Clone, Copy, Debug)]
struct Limits {
    per_chain: usize,
    total: usize,
}

#[derive(Clone, Copy, Debug)]
struct Progress {
    /// The last stage met. `None` after completion: the entity cannot start the chain again for one span.
    stage: Option<usize>,
    since: Timestamp,
}

/// An event brought chain `chain` to stage `stage`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Move {
    chain: usize,
    stage: usize,
}

impl ChainTracker {
    pub fn new(chains: Vec<KillChain>) -> Self {
        let progress = chains.iter().map(|_| HashMap::new()).collect();
        Self {
            chains,
            progress,
            swept: Timestamp::ZERO,
            limits: Limits {
                per_chain: MAX_ENTITIES_PER_CHAIN,
                total: MAX_ENTITIES,
            },
            evicted: 0,
        }
    }

    /// The entities whose progress this tracker dropped to stay within its limits.
    pub fn evicted(&self) -> u64 {
        self.evicted
    }

    pub fn chains(&self) -> &[KillChain] {
        &self.chains
    }

    /// One step for each chain the event moved.
    pub fn observe(&mut self, event: &ChainEvent<'_>) -> Vec<ChainStep> {
        self.advance(event)
            .into_iter()
            .filter_map(|moved| Some(step_of(self.chains.get(moved.chain)?, moved.stage, event)))
            .collect()
    }

    fn advance(&mut self, event: &ChainEvent<'_>) -> Vec<Move> {
        if event.timestamp.saturating_since(self.swept) >= SWEEP_EVERY {
            self.sweep(event.timestamp);
        }
        let limit = self.limits.per_chain;
        let evicted = &mut self.evicted;
        let moves: Vec<Move> = self
            .chains
            .iter()
            .zip(&mut self.progress)
            .enumerate()
            .filter_map(|(chain, (rule, open))| {
                let stage = advance_one(rule, open, event, limit, evicted)?;
                Some(Move { chain, stage })
            })
            .collect();
        if !moves.is_empty() {
            self.hold_total(event);
        }
        moves
    }

    fn sweep(&mut self, now: Timestamp) {
        for (chain, open) in self.chains.iter().zip(&mut self.progress) {
            let kept = STATE_TTL.saturating_add(chain.max_span());
            open.retain(|_, progress| now.saturating_since(progress.since) <= kept);
            give_back(open);
        }
        self.swept = now;
    }

    fn hold_total(&mut self, event: &ChainEvent<'_>) {
        let tracked: usize = self.progress.iter().map(HashMap::len).sum();
        if tracked > self.limits.total
            && let Some(largest) = self.progress.iter_mut().max_by_key(|open| open.len())
        {
            let moved = [Scope::Process, Scope::Cgroup].map(|scope| Entity::of(scope, event));
            self.evicted = self.evicted.saturating_add(evict(largest, &moved));
        }
    }
}

/// The stage of `chain` that the event met for its entity.
fn advance_one(
    chain: &KillChain,
    open: &mut HashMap<Entity, Progress>,
    event: &ChainEvent<'_>,
    limit: usize,
    evicted: &mut u64,
) -> Option<usize> {
    let entity = Entity::of(chain.scope(), event);
    let now = event.timestamp;
    if let Some(known) = open.get(&entity).copied() {
        let age = now.saturating_since(known.since);
        match known.stage {
            None if age < chain.max_span() => return None,
            Some(stage) if age <= STATE_TTL.saturating_add(chain.max_span()) => {
                let next = stage.saturating_add(1);
                if chain.continues(next, event, known.since) {
                    let stage = (next.saturating_add(1) < chain.stage_count()).then_some(next);
                    open.insert(entity, Progress { stage, since: now });
                    return Some(next);
                }
            }
            _ => {
                open.remove(&entity);
            }
        }
    }
    // The first stage starts the chain over, wherever it stood.
    if !chain.starts(event) {
        return None;
    }
    if open.len() >= limit && !open.contains_key(&entity) {
        *evicted = evicted.saturating_add(evict(open, &[]));
    }
    let started = Progress {
        stage: Some(0),
        since: now,
    };
    open.insert(entity, started);
    Some(0)
}

/// Drops an eighth, in bulk so that each entity of a flood pays a small, constant price. Entities at the first stage and
/// completed ones go before those further along. Chance picks among equals, not age, which the order of the events would
/// decide. What `moved` names goes last. Returns how many it dropped.
fn evict(open: &mut HashMap<Entity, Progress>, moved: &[Entity]) -> u64 {
    // New keys each time: the map's own order would spare the same entries round after round.
    let chance = RandomState::new();
    let rank = |entity: &Entity, progress: &Progress| {
        let further = progress.stage.is_some_and(|stage| stage > 0);
        (moved.contains(entity), further, chance.hash_one(entity))
    };
    let mut ranks: Vec<_> = open
        .iter()
        .map(|(entity, progress)| rank(entity, progress))
        .collect();
    let before = ranks.len();
    if before == 0 {
        return 0;
    }
    let (_, &mut last_dropped, _) = ranks.select_nth_unstable(before / 8);
    open.retain(|entity, progress| rank(entity, progress) > last_dropped);
    give_back(open);
    before.saturating_sub(open.len()) as u64
}

/// A map keeps its buckets when entries leave, so the limits on entries would not limit the memory.
fn give_back(open: &mut HashMap<Entity, Progress>) {
    open.shrink_to(open.len().saturating_mul(2));
}

fn step_of(chain: &KillChain, stage: usize, event: &ChainEvent<'_>) -> ChainStep {
    let entity = Entity::of(chain.scope(), event);
    let key = EntityKey {
        chain_id: chain.id().to_owned(),
        entity,
    };
    // 1 once the chain completed, 2 one step before that.
    let left = chain.stage_count().saturating_sub(stage);
    if left == 2
        && let Some(plan) = chain
            .arm_plan()
            .filter(|plan| entity.can_be_armed() && plan.fits(event))
    {
        return ChainStep::Arm(ArmRequest {
            key,
            event_names: plan.event_names.clone(),
            public_only: plan.public_only,
            within: chain.last_window(),
        });
    }
    if left == 1 {
        let label = chain.label().to_owned();
        ChainStep::Complete(Completion { key, label })
    } else {
        ChainStep::Disarm(key)
    }
}

impl Entity {
    fn of(scope: Scope, event: &ChainEvent<'_>) -> Self {
        match scope {
            Scope::Process => Self::Process {
                pid: event.pid,
                start_ns: event.process_start_ns,
            },
            Scope::Cgroup => Self::Cgroup(event.cgroup_id),
        }
    }

    /// The kernel tells a process from a later one only by its start, and the root cgroup of a version 1 host holds
    /// every process.
    fn can_be_armed(self) -> bool {
        match self {
            Self::Process { pid, start_ns } => pid > 1 && start_ns != 0,
            Self::Cgroup(id) => id > 1,
        }
    }
}

#[cfg(test)]
mod tests;

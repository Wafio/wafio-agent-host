//! Kill policies that BPF-LSM enforces by denying the operation.

mod arms;
mod compile;
mod sync;

use wafio_host_bpf::abi::{LSM_STAT_ARMED, LSM_STAT_PENDING, LSM_STAT_POLICY, LSM_STAT_UNSURE};
use wafio_host_bpf::{LsmMaps, MapError};
use wafio_host_model::trace::EnforcementPolicy;

use crate::clock::monotonic_ns;
use arms::Arms;
pub(crate) use arms::{Holder, Wish};
pub(crate) use compile::{NETWORK_HOOKS, hook_of};
use compile::{Room, Tables, compile};

/// Operations the object denied: by a policy, for a kill on its way, by the arm of a chain. `unsure` were not denied,
/// because a condition could not be checked.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Denials {
    pub policy: u64,
    pub killed: u64,
    pub armed: u64,
    pub unsure: u64,
}

/// The maps of the LSM object and what the agent wrote to them.
pub(crate) struct Lsm {
    maps: LsmMaps,
    agent_pid: u32,
    /// What the policies compile to.
    tables: Tables,
    /// Kill chains are at work, so the object stays on without a kill policy.
    chains: bool,
    /// The tables and the gate in the maps; `None` before the first write and after a failed one.
    written: Option<(Tables, bool)>,
    active: Vec<u32>,
    arms: Arms,
}

impl Lsm {
    pub(crate) fn new(maps: LsmMaps, agent_pid: u32) -> Self {
        Self {
            maps,
            agent_pid,
            tables: Tables::default(),
            chains: false,
            written: None,
            active: Vec::new(),
            arms: Arms::default(),
        }
    }

    /// `policies` are in ascending order of their ids.
    pub(crate) fn set_policies<'a>(
        &mut self,
        policies: impl Iterator<Item = &'a EnforcementPolicy>,
    ) {
        let capacity = |of: u32| usize::try_from(of).unwrap_or(usize::MAX);
        let room = Room {
            names: capacity(self.maps.names.capacity()),
            paths: capacity(self.maps.paths.capacity()),
        };
        self.tables = compile(policies, room);
        self.sync();
    }

    /// The object ignores arms while it is off, and refuses the operations of a process with a kill on its way only
    /// while it is on.
    pub(crate) fn keep_on(&mut self) {
        if !self.chains {
            self.chains = true;
            self.sync();
        }
    }

    pub(crate) fn arm(&mut self, wish: &Wish<'_>) -> Result<(), MapError> {
        self.arms.arm(&mut self.maps, wish)
    }

    pub(crate) fn disarm(&mut self, holder: Holder, chain: &str) -> Result<(), MapError> {
        self.arms.disarm(&mut self.maps, holder, chain)
    }

    /// `true` first when the kernel refused the step of `event`, which completed the chain.
    pub(crate) fn release(
        &mut self,
        holder: Holder,
        chain: &str,
        event: &str,
        event_ns: u64,
    ) -> (bool, Result<(), MapError>) {
        let attached = sync::attached(&self.maps.hooks);
        let hook = hook_of(event).map_or(0, |hook| 1 << hook) & attached;
        self.arms
            .release(&mut self.maps, holder, chain, hook, event_ns)
    }

    pub(crate) fn expire_arms(&mut self) -> Result<(), MapError> {
        self.arms.expire(&mut self.maps, monotonic_ns())
    }

    pub(crate) fn clear_arms(&mut self) -> Result<(), MapError> {
        let cleared = self.arms.clear(&mut self.maps);
        if std::mem::take(&mut self.chains) {
            self.sync();
        }
        cleared
    }

    /// The kill policies that deny on this host.
    pub(crate) fn active(&self) -> &[u32] {
        &self.active
    }

    pub(crate) fn denials(&self) -> Denials {
        let sum = |key| {
            let counts = self.maps.stats.get(&key).ok().flatten();
            counts.map_or(0, |per_cpu| per_cpu.0.iter().sum())
        };
        Denials {
            policy: sum(LSM_STAT_POLICY),
            killed: sum(LSM_STAT_PENDING),
            armed: sum(LSM_STAT_ARMED),
            unsure: sum(LSM_STAT_UNSURE),
        }
    }
}

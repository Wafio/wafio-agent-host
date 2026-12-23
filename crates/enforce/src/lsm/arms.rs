//! Denies one step to one process or cgroup for a limited time.

use std::collections::{BTreeMap, HashMap};

use wafio_host_bpf::abi::{LSM_ARM_PUBLIC, LsmArm};
use wafio_host_bpf::{LsmMaps, MapError};

use super::compile::NETWORK_HOOKS;
use crate::clock::{NS_PER_SECOND, monotonic_ns};

/// How long the arm of a completed chain still denies. The step that completes a chain is traced when its call
/// starts, so the agent can act on it before that call reaches its hook.
const COMPLETION_GRACE_NS: u64 = NS_PER_SECOND;

/// The key of the kernel maps.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Holder {
    /// A process by its id; the start time in the value tells it from a later one.
    Task {
        pid: u32,
        start_ticks: u64,
    },
    Cgroup(u64),
}

impl Holder {
    fn slot(self) -> Slot {
        match self {
            Self::Task { pid, .. } => Slot::Task(pid),
            Self::Cgroup(id) => Slot::Cgroup(id),
        }
    }

    fn start_ticks(self) -> u64 {
        match self {
            Self::Task { start_ticks, .. } => start_ticks,
            Self::Cgroup(_) => 0,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Slot {
    Task(u32),
    Cgroup(u64),
}

/// What one chain denies.
#[derive(Clone, Copy)]
struct Arm {
    hooks: u64,
    public_only: bool,
    expires_ns: u64,
    /// When it reached the kernel.
    armed_ns: u64,
}

/// The arms of one kernel entry.
struct Held {
    start_ticks: u64,
    chains: BTreeMap<String, Arm>,
}

/// What a chain asks for.
pub(crate) struct Wish<'a> {
    pub holder: Holder,
    pub chain: &'a str,
    pub hooks: u64,
    pub public_only: bool,
    pub within_ns: u64,
}

#[derive(Default)]
pub(super) struct Arms {
    held: HashMap<Slot, Held>,
    /// The latest expiry written to `arm_until`.
    until_ns: u64,
    /// No arm ends before this, so `expire` mostly costs one comparison.
    next_ns: u64,
}

impl Arms {
    /// Refuses a new entity when the map is full: the kernel's map would drop an older arm without a word.
    pub(super) fn arm(&mut self, maps: &mut LsmMaps, wish: &Wish<'_>) -> Result<(), MapError> {
        let now = monotonic_ns();
        let slot = wish.holder.slot();
        // Two threads read the events, so an arm for the earlier process of this id can come last.
        if (self.held.get(&slot)).is_some_and(|held| wish.holder.start_ticks() < held.start_ticks) {
            return Ok(());
        }
        if !self.held.contains_key(&slot) && self.full(maps, slot) {
            self.expire(maps, now)?;
            if self.full(maps, slot) {
                return Err(MapError::Full);
            }
        }
        let held = self.held.entry(slot).or_insert_with(|| Held {
            start_ticks: wish.holder.start_ticks(),
            chains: BTreeMap::new(),
        });
        if held.start_ticks != wish.holder.start_ticks() {
            // The process id was reused.
            held.start_ticks = wish.holder.start_ticks();
            held.chains.clear();
        }
        let again = held.chains.get(wish.chain).filter(|a| a.expires_ns > now);
        // `u64::MAX`: its write failed, so it never reached the kernel.
        let armed = again.map(|a| a.armed_ns).filter(|at| *at != u64::MAX);
        let arm = Arm {
            hooks: wish.hooks,
            public_only: wish.public_only,
            expires_ns: now.saturating_add(wish.within_ns),
            armed_ns: armed.unwrap_or(u64::MAX),
        };
        held.chains.insert(wish.chain.to_owned(), arm);
        self.write(maps, slot, now)?;
        if armed.is_none() {
            // In the kernel from here on, not from before the write.
            let written = monotonic_ns();
            if let Some(arm) = self.chain_mut(slot, wish.chain) {
                arm.armed_ns = written;
            }
        }
        Ok(())
    }

    pub(super) fn disarm(
        &mut self,
        maps: &mut LsmMaps,
        holder: Holder,
        chain: &str,
    ) -> Result<(), MapError> {
        let slot = holder.slot();
        let removed = (self.held.get_mut(&slot))
            .filter(|held| held.start_ticks == holder.start_ticks())
            .and_then(|held| held.chains.remove(chain));
        match removed {
            Some(_) => self.write(maps, slot, monotonic_ns()),
            None => Ok(()),
        }
    }

    /// Ends the arm of a chain that the event of `hook` at `event_ns` completed. It stays a moment longer. The first
    /// value says that the kernel refused that step: the arm covered its hook, `attached` has a program there, the arm
    /// was there before the call started, and the kernel still holds it.
    pub(super) fn release(
        &mut self,
        maps: &mut LsmMaps,
        holder: Holder,
        chain: &str,
        hook: u64,
        event_ns: u64,
    ) -> (bool, Result<(), MapError>) {
        let slot = holder.slot();
        let now = monotonic_ns();
        let same = self.held.get(&slot);
        if same.is_none_or(|held| held.start_ticks != holder.start_ticks()) {
            return (false, Ok(()));
        }
        let Some(arm) = self.chain_mut(slot, chain) else {
            return (false, Ok(()));
        };
        let covered = arm.hooks & hook != 0 && arm.armed_ns < event_ns && event_ns < arm.expires_ns;
        arm.expires_ns = arm.expires_ns.min(now.saturating_add(COMPLETION_GRACE_NS));
        let denied = covered
            && matches!(lookup(maps, slot), Ok(Some(entry))
                if entry.hooks & hook != 0
                    && entry.expires_ns > event_ns
                    && entry.start_ticks == holder.start_ticks());
        (denied, self.write(maps, slot, now))
    }

    /// Rewrites every entry with an arm whose time is up. An entry has one deadline, the latest of its arms, so the
    /// hooks of a shorter arm would deny until the longest one ends.
    pub(super) fn expire(&mut self, maps: &mut LsmMaps, now: u64) -> Result<(), MapError> {
        if now < self.next_ns {
            return Ok(());
        }
        let ended: Vec<Slot> = (self.held.iter())
            .filter(|(_, held)| held.chains.values().any(|arm| arm.expires_ns <= now))
            .map(|(slot, _)| *slot)
            .collect();
        let mut result = Ok(());
        for slot in ended {
            result = result.and(self.write(maps, slot, now));
        }
        let arms = self.held.values().flat_map(|held| held.chains.values());
        self.next_ns = arms.map(|arm| arm.expires_ns).min().unwrap_or(u64::MAX);
        result
    }

    /// Goes on past a failed removal, and moves the deadline back so that an entry left behind denies nothing.
    pub(super) fn clear(&mut self, maps: &mut LsmMaps) -> Result<(), MapError> {
        let mut result = Ok(());
        for slot in std::mem::take(&mut self.held).into_keys() {
            result = result.and(remove(maps, slot));
        }
        self.until_ns = 0;
        result.and(maps.arm_until.insert(&0, &0))
    }

    fn chain_mut(&mut self, slot: Slot, chain: &str) -> Option<&mut Arm> {
        self.held.get_mut(&slot)?.chains.get_mut(chain)
    }

    fn full(&self, maps: &LsmMaps, slot: Slot) -> bool {
        let (capacity, task) = match slot {
            Slot::Task(_) => (maps.arm_task.capacity(), true),
            Slot::Cgroup(_) => (maps.arm_cgroup.capacity(), false),
        };
        let capacity = usize::try_from(capacity).unwrap_or(usize::MAX);
        self.held.len() >= capacity
            && (self.held.keys())
                .filter(|held| matches!(held, Slot::Task(_)) == task)
                .count()
                >= capacity
    }

    /// Writes the union of the live arms of one entry, or removes the entry when none is left. The destination is
    /// narrowed to public ones only when every arm on a network hook asks for that.
    fn write(&mut self, maps: &mut LsmMaps, slot: Slot, now: u64) -> Result<(), MapError> {
        let Some(held) = self.held.get_mut(&slot) else {
            return Ok(());
        };
        held.chains.retain(|_, arm| arm.expires_ns > now);
        let mut entry = LsmArm {
            start_ticks: held.start_ticks,
            ..LsmArm::default()
        };
        let (mut public, mut network) = (true, false);
        for arm in held.chains.values() {
            entry.hooks |= arm.hooks;
            entry.expires_ns = entry.expires_ns.max(arm.expires_ns);
            self.next_ns = self.next_ns.min(arm.expires_ns);
            if arm.hooks & NETWORK_HOOKS != 0 {
                network = true;
                public &= arm.public_only;
            }
        }
        if entry.hooks == 0 {
            self.held.remove(&slot);
            return remove(maps, slot);
        }
        if network && public {
            entry.flags = LSM_ARM_PUBLIC;
        }
        match slot {
            Slot::Task(pid) => maps.arm_task.insert(&pid, &entry)?,
            Slot::Cgroup(id) => maps.arm_cgroup.insert(&id, &entry)?,
        }
        if entry.expires_ns > self.until_ns {
            maps.arm_until.insert(&0, &entry.expires_ns)?;
            self.until_ns = entry.expires_ns;
        }
        Ok(())
    }
}

fn lookup(maps: &LsmMaps, slot: Slot) -> Result<Option<LsmArm>, MapError> {
    match slot {
        Slot::Task(pid) => maps.arm_task.get(&pid),
        Slot::Cgroup(id) => maps.arm_cgroup.get(&id),
    }
}

fn remove(maps: &mut LsmMaps, slot: Slot) -> Result<(), MapError> {
    match slot {
        Slot::Task(pid) => maps.arm_task.remove(&pid)?,
        Slot::Cgroup(id) => maps.arm_cgroup.remove(&id)?,
    };
    Ok(())
}

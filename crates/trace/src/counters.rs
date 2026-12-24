//! Reads the per-CPU counters of the kernel.

use wafio_host_bpf::{Map, PerCpu, RuntimeMaps, abi};

use crate::loss::{ByKind, RingLoss};

pub(crate) type Counters = dyn Map<u32, PerCpu<u64>>;

/// Over every CPU; a slot nothing wrote is 0. `None` when the slot cannot be read: taken as 0, the next good read
/// would look like new loss.
pub(crate) fn sum(map: &Counters, slot: u32) -> Option<u64> {
    let per_cpu = map.get(&slot).ok()?;
    let values = per_cpu.map(|per_cpu| per_cpu.0).unwrap_or_default();
    Some(values.into_iter().fold(0, u64::saturating_add))
}

/// One counter for each kind, by its id. Slot 0 is no kind: of the shed counters it holds the events over the share of
/// one user.
pub(crate) fn by_kind(map: &Counters) -> Option<ByKind> {
    let mut counts = ByKind::default();
    for (slot, count) in (0..).zip(&mut counts) {
        *count = sum(map, slot)?;
    }
    Some(counts)
}

pub(crate) fn ring_loss(maps: &RuntimeMaps) -> Option<RingLoss> {
    let priority = |slot| {
        let stats = maps.priority_stats.as_deref();
        stats.map_or(Some(0), |stats| sum(stats, slot))
    };
    Some(RingLoss {
        dropped: sum(maps.dropped.as_ref(), 0)?,
        priority_full: priority(abi::PRIORITY_FULL)?,
        priority_lost: priority(abi::PRIORITY_LOST)?,
    })
}

pub(crate) fn shed(maps: &RuntimeMaps) -> Option<ByKind> {
    let map = maps.shed.as_deref();
    map.map_or_else(|| Some(ByKind::default()), by_kind)
}

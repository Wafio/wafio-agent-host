//! Reads the per-CPU counters of the kernel.

use wafio_host_bpf::{Map, PerCpu, RuntimeMaps, abi};

use crate::loss::{ByKind, RingLoss};

pub(crate) type Counters = dyn Map<u32, PerCpu<u64>>;

/// Over every CPU; 0 for a slot that cannot be read.
pub(crate) fn sum(map: &Counters, slot: u32) -> u64 {
    let Ok(Some(per_cpu)) = map.get(&slot) else {
        return 0;
    };
    per_cpu.0.iter().copied().fold(0, u64::saturating_add)
}

/// One counter for each kind, by its id.
pub(crate) fn by_kind(map: &Counters) -> ByKind {
    let mut counts = ByKind::default();
    for (slot, count) in (0..).zip(&mut counts).skip(1) {
        *count = sum(map, slot);
    }
    counts
}

pub(crate) fn ring_loss(maps: &RuntimeMaps) -> RingLoss {
    let priority = |slot| {
        let stats = maps.priority_stats.as_deref();
        stats.map_or(0, |stats| sum(stats, slot))
    };
    RingLoss {
        dropped: sum(maps.dropped.as_ref(), 0),
        priority_full: priority(abi::PRIORITY_FULL),
        priority_lost: priority(abi::PRIORITY_LOST),
    }
}

pub(crate) fn shed(maps: &RuntimeMaps) -> ByKind {
    maps.shed.as_deref().map_or_else(ByKind::default, by_kind)
}

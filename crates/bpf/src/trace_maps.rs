//! The maps of the trace object, by the crate that uses them. `None` is a map that objects of an older release lack.

use crate::{
    BoxMap, PerCpu,
    abi::{
        DeferredSignal, ProtectedImage, ProtectedImageKey, TraceConfig, TraceEnforceRule,
        TraceOpenCtl, TracePriorityCtl, TracePriorityRule,
    },
};

pub struct TraceMaps {
    pub protect: ProtectMaps,
    pub enforce: EnforceMaps,
    pub runtime: RuntimeMaps,
}

pub struct ProtectMaps {
    /// Process id to start time in clock ticks.
    pub tgids: Option<BoxMap<u32, u64>>,
    pub images: Option<BoxMap<ProtectedImageKey, ProtectedImage>>,
    /// Fork inserts of the kernel. Slot 0: left, slot 1: refused, slot 2: the most that slot 0 may hold.
    pub fork_budget: Option<BoxMap<u32, i64>>,
}

pub struct EnforceMaps {
    /// Rules the kernel enforces, by event type.
    pub rules: BoxMap<u32, TraceEnforceRule>,
    pub deferred: Option<BoxMap<u32, DeferredSignal>>,
    /// Which events take the ring of kill candidates.
    pub priority_rules: Option<BoxMap<u32, TracePriorityRule>>,
    pub priority_ctl: Option<BoxMap<u32, TracePriorityCtl>>,
    /// Hashed file names of the kill candidates.
    pub priority_names: Option<BoxMap<u64, u8>>,
    /// Hashed path components the kernel never sheds, with the `KEEP_*` bits.
    pub keep_names: Option<BoxMap<u64, u8>>,
}

pub struct RuntimeMaps {
    pub config: BoxMap<u32, TraceConfig>,
    /// Events the full ring refused, by event type.
    pub dropped: BoxMap<u32, PerCpu<u64>>,
    /// Events held back to keep room in the ring, by event type.
    pub shed: Option<BoxMap<u32, PerCpu<u64>>>,
    /// Kill candidates. Slot 0: routed, slot 1: found their ring full, slot 2: lost.
    pub priority_stats: Option<BoxMap<u32, PerCpu<u64>>>,
    pub open_ctl: Option<BoxMap<u32, TraceOpenCtl>>,
    pub open_stats: Option<BoxMap<u32, PerCpu<u64>>>,
    /// Keys only: the opens that wait for their result.
    pub open_pending: Option<BoxMap<u64, ()>>,
}

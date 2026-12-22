//! The maps of the trace object, by the crate that uses them. `None` is a map that objects of an older release lack.

use aya::Ebpf;

use crate::{
    BoxMap, MapError, PerCpu,
    abi::{
        DeferredSignal, ProtectedImage, ProtectedImageKey, TraceConfig, TraceEnforceRule,
        TraceOpenCtl, TracePriorityCtl, TracePriorityRule, WafioEvent,
    },
    map::{Objects, array, hash, keys_only, per_cpu_array, refused},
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

const IMAGES: &str = "trace_protected_images";
const RULES: &str = "trace_enforce_map";

impl TraceMaps {
    #[cfg_attr(not(test), expect(dead_code, reason = "the program types call it"))]
    pub(crate) fn take(trace: &mut Ebpf) -> Result<Self, MapError> {
        let mut from = Objects(vec![trace]);
        Ok(Self {
            protect: ProtectMaps::take(&mut from)?,
            enforce: EnforceMaps::take(&mut from)?,
            runtime: RuntimeMaps::take(&mut from)?,
        })
    }
}

impl ProtectMaps {
    fn take(from: &mut Objects<'_>) -> Result<Self, MapError> {
        let tgids = from.optional("trace_protected_tgids", hash)?;
        let size = from.value_size(IMAGES)?;
        let wanted = size_of::<ProtectedImage>();
        let images = match size {
            Some(size) if size as usize != wanted => {
                tracing::warn!(
                    "{IMAGES} has {size}-byte values and this agent writes {wanted}: the object is not from this \
                     release, so it is not used"
                );
                None
            }
            _ => from.optional(IMAGES, hash)?,
        };
        if images.is_none() {
            tracing::warn!(
                "trace object has no {IMAGES}: the kernel keeps no protected entry across exec and children of \
                 protected processes are not inherited"
            );
        }
        Ok(Self {
            tgids,
            images,
            fork_budget: from.optional("trace_protected_budget", array)?,
        })
    }
}

impl EnforceMaps {
    fn take(from: &mut Objects<'_>) -> Result<Self, MapError> {
        // Without the scratch map the object's programs cannot decide on their own.
        let independent = from.has("trace_scratch");
        if !independent {
            tracing::warn!(
                "kernel enforcement unavailable: trace object lacks independent enforcement ABI"
            );
        }
        let rules = from.optional(RULES, hash)?.filter(|_| independent);
        if rules.is_some() {
            tracing::info!("enforcement map loaded — kernel-side enforcement available");
        } else {
            tracing::warn!(
                "warning: enforcement map not found — kernel-side enforcement unavailable"
            );
        }
        let unavailable = || refused(RULES, "the trace object cannot enforce in the kernel");
        Ok(Self {
            rules: rules.unwrap_or_else(unavailable),
            deferred: from.optional("trace_deferred_signals", hash)?,
            priority_rules: from.optional("trace_priority_rules", array)?,
            priority_ctl: from.optional("trace_priority_ctl", array)?,
            priority_names: from.optional("trace_priority_names", hash)?,
            keep_names: from.optional("trace_keep_names", hash)?,
        })
    }
}

impl RuntimeMaps {
    fn take(from: &mut Objects<'_>) -> Result<Self, MapError> {
        // The value is the whole event; the agent only counts the keys.
        let pending = from.optional("trace_open_pending", hash::<u64, WafioEvent>)?;
        Ok(Self {
            config: from.required("trace_config_map", array)?,
            dropped: from.required("trace_stats", per_cpu_array)?,
            shed: from.optional("trace_shed_stats", per_cpu_array)?,
            priority_stats: from.optional("trace_priority_stats", per_cpu_array)?,
            open_ctl: from.optional("trace_open_ctl", array)?,
            open_stats: from.optional("trace_open_stats", per_cpu_array)?,
            open_pending: pending.map(keys_only),
        })
    }
}

//! Writes the trace config to the kernel: enabled kinds, lowest severity, the agent's own events.

use wafio_host_bpf::abi;
use wafio_host_model::trace::{EVENT_KINDS, Severity, TraceConfig};

#[cfg(test)]
mod tests;

/// Every kind from info up, without the agent's own events.
pub(crate) fn initial() -> TraceConfig {
    TraceConfig {
        enabled: true,
        min_severity: Severity::Info.name().to_owned(),
        filter_self: true,
        ..TraceConfig::default()
    }
}

/// What the kernel holds for `config`. A severity it does not know counts as info.
pub(crate) fn for_kernel(config: &TraceConfig, agent_pid: u32) -> abi::TraceConfig {
    abi::TraceConfig {
        enabled: u32::from(config.enabled),
        event_mask_lo: config.event_mask(),
        min_severity: Severity::from_name(&config.min_severity)
            .unwrap_or_default()
            .number(),
        filter_own_pid: u32::from(config.filter_self),
        agent_pid,
        pad: [0; 3],
    }
}

/// The config as the API reports it: the names of the enabled kinds, in the order of their ids.
pub(crate) fn from_kernel(kernel: &abi::TraceConfig) -> TraceConfig {
    let enabled = |id: u32| {
        let bit = id.checked_sub(1).and_then(|shift| 1_u32.checked_shl(shift));
        bit.is_some_and(|bit| kernel.event_mask_lo & bit != 0)
    };
    TraceConfig {
        enabled: kernel.enabled != 0,
        event_types: EVENT_KINDS
            .iter()
            .filter(|kind| enabled(kind.id))
            .map(|kind| kind.name.to_owned())
            .collect(),
        min_severity: Severity::from_number(kernel.min_severity)
            .unwrap_or_default()
            .name()
            .to_owned(),
        filter_self: kernel.filter_own_pid != 0,
        filtered_pids: Vec::new(),
    }
}

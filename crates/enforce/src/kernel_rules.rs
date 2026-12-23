//! Picks the policies the kernel enforces itself and writes one rule for each event type.

use std::cmp::Reverse;
use std::collections::BTreeMap;

use wafio_host_bpf::abi::TraceEnforceRule;
use wafio_host_bpf::{BoxMap, MapError};
use wafio_host_model::trace::{EVENT_KINDS, EnforcementPolicy, EventKind};

use crate::matcher::rank;

pub(crate) type Rules = BTreeMap<u32, TraceEnforceRule>;

fn selects(policy: &EnforcementPolicy, kind: &EventKind) -> bool {
    let kinds = &policy.event_types;
    policy.enabled
        && policy.kernel_enforce
        && (kinds.is_empty() || kinds.iter().any(|k| k.eq_ignore_ascii_case(kind.name)))
}

fn leave_to_the_agent(policy: &mut EnforcementPolicy) {
    policy.kernel_enforce = false;
    policy.auto_downgraded = true;
    policy.enforcement_mode = "downgraded".into();
}

/// The rule of each event kind. A policy the kernel cannot hold is changed to say that the agent enforces it.
/// `policies` have their enforcement mode resolved; without `has_table` the kernel enforces none of them.
pub(crate) fn choose(policies: &mut [EnforcementPolicy], has_table: bool) -> Rules {
    if !has_table {
        policies
            .iter_mut()
            .filter(|p| p.kernel_enforce)
            .for_each(leave_to_the_agent);
        return Rules::new();
    }
    // One slot holds one threshold, so policies that disagree about it on a kind all go to the agent.
    let mixed: Vec<bool> = {
        let mut mixed = vec![false; policies.len()];
        for kind in &EVENT_KINDS {
            let group: Vec<_> = (policies.iter().enumerate())
                .filter(|(_, p)| selects(p, kind))
                .map(|(index, p)| (index, p.parsed_min_severity()))
                .collect();
            if group.windows(2).any(|pair| pair[0].1 != pair[1].1) {
                for (index, _) in group {
                    mixed[index] = true;
                }
            }
        }
        mixed
    };
    for (policy, mixed) in policies.iter_mut().zip(mixed) {
        if mixed {
            leave_to_the_agent(policy);
        }
    }
    EVENT_KINDS
        .iter()
        .filter_map(|kind| {
            let strongest = policies
                .iter()
                .filter(|p| selects(p, kind))
                .min_by_key(|p| (Reverse(rank(p.parsed_action())), p.id))?;
            let rule = TraceEnforceRule {
                enabled: 1,
                action: strongest.parsed_action().number(),
                min_severity: strongest.parsed_min_severity().number(),
                policy_id: strongest.id,
            };
            Some((kind.id, rule))
        })
        .collect()
}

/// Writes `rules` and removes the rule of every other kind.
pub(crate) fn write(
    table: &mut BoxMap<u32, TraceEnforceRule>,
    rules: &Rules,
) -> Result<(), MapError> {
    for kind in EVENT_KINDS.iter().filter(|k| !rules.contains_key(&k.id)) {
        table.remove(&kind.id)?;
    }
    for (kind, rule) in rules {
        table.insert(kind, rule)?;
    }
    Ok(())
}

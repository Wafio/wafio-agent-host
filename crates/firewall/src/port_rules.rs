//! Writes the port rules and the port policy, and reads them back.

use std::collections::HashSet;

use wafio_host_bpf::{FirewallMaps, MapError, abi};
use wafio_host_model::{
    Timestamp,
    firewall::{
        ControlPlaneEgress, FeatureSet, GuardCode, GuardFinding, OtherProtocols, PortPolicy,
        PortPolicyConfig,
    },
};

use crate::{
    clock::{Now, whole_seconds},
    keys::{direction_name, port_key, rule_proto_name},
};

#[cfg(test)]
mod tests;

const BATCH_REFUSED: &str = "port policy batch not applied";

/// A rule as the map would hold it.
pub(crate) struct Resolved {
    pub key: abi::PortPolicyKey,
    pub action: u32,
    pub deadline: Option<Timestamp>,
    /// Already over: the rule empties its slot.
    pub expired: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PortWrite {
    Put(PortPolicy),
    Remove(abi::PortPolicyKey),
}

pub(crate) fn key_of(rule: &PortPolicy) -> abi::PortPolicyKey {
    port_key(rule.port, &rule.proto, &rule.direction)
}

fn action_number(action: &str) -> u32 {
    match action {
        "allow" => abi::ACTION_ALLOW,
        "log" => abi::ACTION_LOG,
        _ => abi::ACTION_DROP,
    }
}

fn action_name(action: u32) -> &'static str {
    match action {
        abi::ACTION_ALLOW => "allow",
        abi::ACTION_LOG => "log",
        _ => "drop",
    }
}

/// What a checked rule puts in the map. `PortPolicy::check` first: an unknown action, protocol or direction must be
/// refused, never read as drop or any.
pub(crate) fn resolve(rule: &PortPolicy, now: Timestamp) -> Resolved {
    let deadline = rule.deadline(now);
    Resolved {
        key: key_of(rule),
        action: action_number(&rule.action),
        deadline,
        expired: deadline.is_some_and(|at| at <= now),
    }
}

/// One rule for each key, the last of the request, in the order of the request.
pub(crate) fn last_per_key(rules: &[PortPolicy]) -> Vec<&PortPolicy> {
    let mut taken = HashSet::new();
    let mut last: Vec<&PortPolicy> = rules
        .iter()
        .rev()
        .filter(|rule| taken.insert(key_of(rule)))
        .collect();
    last.reverse();
    last
}

/// The writes that make the table hold `desired`, in order: allow rules in place first, then the others, then the
/// stale rules that drop or log, and the stale allow rules last, so a default deny never meets a hole where its allow
/// used to be. Only when the table cannot hold the old and the new keys together do the stale deny rules go first,
/// which only loosens the policy.
pub(crate) fn plan(
    live: &[PortPolicy],
    desired: &[PortPolicy],
    capacity: usize,
) -> Result<Vec<PortWrite>, GuardFinding> {
    let desired = last_per_key(desired);
    for rule in &desired {
        rule.check()?;
    }
    let too_many = |what: &str| GuardFinding {
        code: GuardCode::IpListBatch,
        detail: format!("{BATCH_REFUSED}: port policy map {what} {capacity} rules"),
    };
    if live.len() > capacity {
        return Err(too_many("holds more than"));
    }
    let wanted: HashSet<_> = desired.iter().map(|rule| key_of(rule)).collect();
    let held: HashSet<_> = live.iter().map(key_of).collect();
    let (stale_allow, stale_deny): (Vec<_>, Vec<_>) = live
        .iter()
        .filter(|rule| !wanted.contains(&key_of(rule)))
        .partition(|rule| rule.action == "allow");
    let new = wanted.difference(&held).count();
    let deny_first = live.len() + new > capacity;
    if deny_first && live.len() - stale_deny.len() + new > capacity {
        return Err(too_many("would exceed"));
    }

    let removals = |rules: &[&PortPolicy]| -> Vec<PortWrite> {
        rules
            .iter()
            .map(|rule| PortWrite::Remove(key_of(rule)))
            .collect()
    };
    let (allows, others): (Vec<&PortPolicy>, Vec<&PortPolicy>) = desired
        .iter()
        .copied()
        .partition(|rule| rule.action == "allow");
    let puts = allows
        .into_iter()
        .chain(others)
        .map(|rule| PortWrite::Put(rule.clone()));
    let mut writes = Vec::new();
    if deny_first {
        writes.extend(removals(&stale_deny));
    }
    writes.extend(puts);
    if !deny_first {
        writes.extend(removals(&stale_deny));
    }
    writes.extend(removals(&stale_allow));
    Ok(writes)
}

/// Writes a checked rule, keeping the hit counter of its key. A rule past its deadline empties the slot instead of
/// being written as a permanent one.
pub(crate) fn put(maps: &mut FirewallMaps, rule: &PortPolicy, now: Now) -> Result<(), MapError> {
    let resolved = resolve(rule, now.wall);
    let key = resolved.key;
    if resolved.expired {
        return maps.port_policy.remove(&key).map(drop);
    }
    let hit_count = maps.port_policy.get(&key)?.map_or(0, |old| old.hit_count);
    let value = abi::PortPolicyVal {
        action: resolved.action,
        pad: 0,
        hit_count,
        added_ns: now.ktime,
        expires_ns: now.expires_ns(resolved.deadline),
    };
    maps.port_policy.insert(&key, &value)
}

/// Stops at the first write that fails; the stale allow rules are then still there.
pub(crate) fn execute(
    maps: &mut FirewallMaps,
    writes: &[PortWrite],
    now: Now,
) -> Result<(), MapError> {
    for write in writes {
        match write {
            PortWrite::Put(rule) => put(maps, rule, now)?,
            PortWrite::Remove(key) => {
                maps.port_policy.remove(key)?;
            }
        }
    }
    Ok(())
}

/// A local batch: every rule or none. Allow rules are written first, so a failure can never leave a deny without the
/// allow that came with it; on a failure each touched key gets its old value back, in reverse order.
pub(crate) fn batch(
    maps: &mut FirewallMaps,
    rules: &[&PortPolicy],
    now: Now,
) -> Result<(), String> {
    let refused = |error: MapError| format!("{BATCH_REFUSED}: {error}");
    let capacity = maps.port_policy.capacity() as usize;
    let mut live = HashSet::new();
    maps.port_policy
        .for_each(&mut |key, _| {
            live.insert(*key);
        })
        .map_err(refused)?;
    let new = rules
        .iter()
        .filter(|rule| !live.contains(&key_of(rule)))
        .count();
    if live.len() + new > capacity {
        return Err(format!(
            "{BATCH_REFUSED}: port policy map would exceed {capacity} rules"
        ));
    }

    let (allows, others): (Vec<&PortPolicy>, Vec<&PortPolicy>) = rules
        .iter()
        .copied()
        .partition(|rule| rule.action == "allow");
    let ordered: Vec<&PortPolicy> = allows.into_iter().chain(others).collect();
    // Every old value is read before the first write, so that a failed read leaves no part of the batch behind.
    let mut before = Vec::with_capacity(ordered.len());
    for rule in &ordered {
        let key = key_of(rule);
        before.push((key, maps.port_policy.get(&key).map_err(refused)?));
    }
    for (written, rule) in ordered.into_iter().enumerate() {
        if let Err(error) = put(maps, rule, now) {
            roll_back(maps, &before[..written]);
            let (port, proto, direction) = (rule.port, &rule.proto, &rule.direction);
            return Err(format!(
                "{BATCH_REFUSED}: rule {port}/{proto}/{direction}: {error}"
            ));
        }
    }
    Ok(())
}

fn roll_back(maps: &mut FirewallMaps, before: &[(abi::PortPolicyKey, Option<abi::PortPolicyVal>)]) {
    for (key, old) in before.iter().rev() {
        let restored = match old {
            Some(value) => maps.port_policy.insert(key, value),
            None => maps.port_policy.remove(key).map(drop),
        };
        if let Err(error) = restored {
            let (port, proto) = (key.port, rule_proto_name(key));
            let direction = direction_name(key.direction);
            tracing::error!(
                "[ebpf] local API: port policy rollback {port}/{proto}/{direction} failed: {error}"
            );
        }
    }
}

/// At most `limit` rules, in map order.
pub(crate) fn rules(
    maps: &FirewallMaps,
    now: Now,
    limit: usize,
) -> Result<Vec<PortPolicy>, MapError> {
    let mut rules = Vec::new();
    let stamp = |ktime: u64| {
        if ktime == 0 {
            String::new()
        } else {
            whole_seconds(now.wall_of(ktime)).to_string()
        }
    };
    maps.port_policy.for_each(&mut |key, value| {
        if rules.len() < limit {
            rules.push(PortPolicy {
                port: key.port,
                proto: rule_proto_name(key),
                direction: direction_name(key.direction).to_owned(),
                action: action_name(value.action).to_owned(),
                ttl_ms: 0,
                hit_count: value.hit_count,
                added_at: stamp(value.added_ns),
                expires_at: stamp(value.expires_ns),
            });
        }
    })?;
    Ok(rules)
}

/// The policy the maps hold; off and allowing before the first write.
pub(crate) fn policy(maps: &FirewallMaps) -> Result<PortPolicyConfig, MapError> {
    let value = maps.port_policy_config.get(&0)?.unwrap_or_default();
    Ok(policy_of(&value))
}

pub(crate) fn policy_of(value: &abi::PortPolicyConfig) -> PortPolicyConfig {
    let name = |deny: u32| if deny == 1 { "deny" } else { "allow" }.to_owned();
    PortPolicyConfig {
        enabled: value.enabled != 0,
        default_ingress: name(value.default_ingress),
        default_egress: name(value.default_egress),
        other_protocols_ingress: other_protocols_name(value.other_protocols),
        other_protocols_egress: other_protocols_name(value.other_protocols >> 8),
        control_plane_egress: if (value.other_protocols >> 16) & 0xff
            == abi::CONTROL_PLANE_AGENTS_ONLY
        {
            "agents_only".to_owned()
        } else {
            String::new()
        },
    }
}

/// Of the low byte of `mode`. Allow is empty, as in a policy without the field.
fn other_protocols_name(mode: u32) -> String {
    match mode & 0xff {
        abi::OTHER_PROTOCOLS_ESSENTIAL => "essential",
        abi::OTHER_PROTOCOLS_DENY => "deny",
        _ => "",
    }
    .to_owned()
}

fn other_protocols_mode(name: &str) -> u32 {
    match OtherProtocols::parse(name).unwrap_or_default() {
        OtherProtocols::Allow => abi::OTHER_PROTOCOLS_ALLOW,
        OtherProtocols::Essential => abi::OTHER_PROTOCOLS_ESSENTIAL,
        OtherProtocols::Deny => abi::OTHER_PROTOCOLS_DENY,
    }
}

/// A default deny for ingress drops the replies of outbound connections unless TC egress records them.
pub(crate) fn check_policy(policy: &PortPolicyConfig, egress_hook: bool) -> Result<(), String> {
    if policy.enabled && policy.default_ingress == "deny" && !egress_hook {
        let refused =
            "ingress deny requires an attached TC egress hook for outbound return traffic";
        return Err(refused.to_owned());
    }
    Ok(())
}

/// Says what the loaded objects will not do with a policy they take.
pub(crate) fn warn_ignored(policy: &PortPolicyConfig, features: FeatureSet) {
    let other = other_protocols_mode(&policy.other_protocols_ingress)
        | other_protocols_mode(&policy.other_protocols_egress);
    if other != 0 && !features.other_protocols {
        tracing::warn!(
            "WARN: the loaded eBPF objects do not apply the mode for protocols without ports: a default deny passes \
             them all (update the objects with the agent)"
        );
    }
    let agents_only = ControlPlaneEgress::parse(&policy.control_plane_egress)
        == Some(ControlPlaneEgress::AgentsOnly);
    if agents_only && !features.control_plane_egress {
        tracing::warn!(
            "WARN: the loaded eBPF objects let every process reach the control plane, the policy only the agents \
             (update the objects with the agent)"
        );
    }
}

pub(crate) fn write_policy(
    maps: &mut FirewallMaps,
    policy: &PortPolicyConfig,
) -> Result<(), MapError> {
    let control_plane = match ControlPlaneEgress::parse(&policy.control_plane_egress) {
        Some(ControlPlaneEgress::AgentsOnly) => abi::CONTROL_PLANE_AGENTS_ONLY,
        _ => 0,
    };
    let value = abi::PortPolicyConfig {
        enabled: policy.enabled.into(),
        default_ingress: (policy.default_ingress == "deny").into(),
        default_egress: (policy.default_egress == "deny").into(),
        other_protocols: other_protocols_mode(&policy.other_protocols_ingress)
            | other_protocols_mode(&policy.other_protocols_egress) << 8
            | control_plane << 16,
    };
    maps.port_policy_config.insert(&0, &value)
}

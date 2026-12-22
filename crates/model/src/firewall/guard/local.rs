//! The state a change on the host leaves behind.

use std::{collections::HashSet, time::Duration};

use super::{
    GuardCode, GuardFinding, HostFacts,
    port_table::{slot, slot_of},
};
use crate::{
    Timestamp,
    firewall::{
        AllowlistEntry, BlocklistEntry, DesiredState, IpEntry, ListChange, PortPolicy, clip,
        normalize_scopes,
    },
    ip::IpPrefix,
};

/// `None` for the changes the lockout check has no say in: an unblock only opens, and jail bans and country entries
/// are not judged.
pub(super) fn state_after(
    change: &ListChange,
    state: &DesiredState,
    host: &HostFacts,
) -> Result<Option<DesiredState>, GuardFinding> {
    if matches!(
        change,
        ListChange::Jail(_)
            | ListChange::RemoveBlocked(_)
            | ListChange::RemoveEgressBlocked(_)
            | ListChange::SetCountries(_)
    ) {
        return Ok(None);
    }
    let mut next = state.clone();
    // One allowlist, so that a change reaches the scoped entries too.
    let scoped = next.allowlist_scoped.take().unwrap_or_default();
    let allow = next.allowlist.get_or_insert_default();
    allow.extend(scoped.into_iter().filter(|entry| !entry.ports.is_empty()));
    match change {
        ListChange::SetConfig(config) => next.config = Some(config.clone()),
        ListChange::SetPortPolicyConfig(policy) => next.port_policy_config = Some(policy.clone()),
        ListChange::UpsertPortPolicies(rules) => {
            upsert(next.port_policies.get_or_insert_default(), rules);
        }
        ListChange::RemovePortPolicy(key) => {
            let removed = slot(key.port, &key.proto, &key.direction);
            let rules = next.port_policies.get_or_insert_default();
            rules.retain(|rule| slot_of(rule) != removed);
        }
        ListChange::AddBlocked(entries) => {
            let block = next.blocklist.get_or_insert_default();
            block.extend(entries.iter().map(|entry| blocked(entry, host.now)));
        }
        ListChange::AddEgressBlocked(entries) => {
            let block = next.egress_blocklist.get_or_insert_default();
            block.extend(entries.iter().map(|entry| blocked(entry, host.now)));
        }
        ListChange::AddAllowed(entries) => add_allowed(allow, entries, host)?,
        ListChange::RemoveAllowed(entries) => {
            remove(allow, entries.iter().map(|entry| entry.ip.as_str()));
        }
        ListChange::Jail(_)
        | ListChange::RemoveBlocked(_)
        | ListChange::RemoveEgressBlocked(_)
        | ListChange::SetCountries(_) => {}
    }
    // The mode the host runs was acknowledged when it was applied.
    next.geo_allow_acknowledged = true;
    Ok(Some(next))
}

/// A rule takes the slot of the rule with its key.
fn upsert(rules: &mut Vec<PortPolicy>, written: &[PortPolicy]) {
    let taken: HashSet<_> = written.iter().map(slot_of).collect();
    rules.retain(|rule| !taken.contains(&slot_of(rule)));
    rules.extend_from_slice(written);
}

fn deadline(ttl_ms: i64, now: Timestamp) -> Option<Timestamp> {
    let ttl = u64::try_from(ttl_ms).ok().filter(|&ttl| ttl > 0)?;
    now.checked_add(Duration::from_millis(ttl))
}

fn blocked(entry: &IpEntry, now: Timestamp) -> BlocklistEntry {
    BlocklistEntry {
        ip: entry.ip.clone(),
        expires_at: deadline(entry.ttl_ms, now),
        ..BlocklistEntry::default()
    }
}

/// An added entry replaces the deadline and the ports of its prefix, so adding the way in again with a TTL, or
/// without SSH, closes it.
fn add_allowed(
    allow: &mut Vec<AllowlistEntry>,
    entries: &[IpEntry],
    host: &HostFacts,
) -> Result<(), GuardFinding> {
    let mut added = Vec::with_capacity(entries.len());
    for entry in entries {
        let ports = normalize_scopes(&entry.ports).map_err(|finding| {
            let detail = format!("{}: {}", clip(&entry.ip), finding.detail);
            GuardFinding::new(finding.code, detail)
        })?;
        added.push(AllowlistEntry {
            ip: entry.ip.clone(),
            expires_at: deadline(entry.ttl_ms, host.now),
            ports,
            ..AllowlistEntry::default()
        });
    }
    if !host.features.allowlist_ports && added.iter().any(|entry| !entry.ports.is_empty()) {
        return Err(GuardFinding::new(
            GuardCode::AllowlistPortsUnsupported,
            "the host's eBPF objects do not enforce port-scoped allowlist entries; update the host agent together \
             with its eBPF objects",
        ));
    }
    for entry in &added {
        IpPrefix::cover(&entry.ip).map_err(|error| GuardFinding::invalid_ip(&error))?;
    }
    remove(allow, added.iter().map(|entry| entry.ip.as_str()));
    allow.append(&mut added);
    Ok(())
}

/// Removes the entries whose prefixes are all named, and an entry that does not parse by its text.
fn remove<'a>(allow: &mut Vec<AllowlistEntry>, named: impl Iterator<Item = &'a str>) {
    let mut prefixes = HashSet::new();
    let mut texts = HashSet::new();
    for ip in named {
        match IpPrefix::cover(ip) {
            Ok(cover) => prefixes.extend(cover),
            Err(_) => {
                texts.insert(ip.trim());
            }
        }
    }
    allow.retain(|entry| match IpPrefix::cover(&entry.ip) {
        Ok(cover) => !cover.iter().all(|prefix| prefixes.contains(prefix)),
        Err(_) => !texts.contains(entry.ip.trim()),
    });
}

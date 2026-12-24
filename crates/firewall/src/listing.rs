//! Reads the maps into the rows of the listings and of the lockout check.

use std::ops::ControlFlow;

use wafio_host_bpf::{
    FirewallMaps, Map, MapError,
    abi::{self, ConnKey, ConnVal},
};
use wafio_host_model::firewall::{AllowlistEntry, BlocklistEntry, PortPolicy, PortPolicySnapshot};

use crate::{
    BandwidthRow, Connection, RuleHits,
    clock::Now,
    keys::{PROTO_TCP, PROTO_UDP},
    list_maps::{self, Entry, List, ListError},
    port_rules,
};

#[cfg(test)]
mod tests;

/// The rules the status and the reports carry.
pub(crate) const REPORTED_RULES: usize = 500;
pub(crate) const DEFAULT_ENTRIES: usize = 1000;
pub(crate) const DEFAULT_ROWS: usize = 100;

pub(crate) fn or_default(limit: usize, default: usize) -> usize {
    if limit == 0 { default } else { limit }
}

impl From<ListError> for MapError {
    fn from(error: ListError) -> Self {
        match error {
            ListError::MapsMissing => Self::Missing("wafio_allow4/wafio_block4"),
            ListError::EgressSubnetsMissing => Self::Missing("wafio_egress_subnet4/6"),
            ListError::Full { .. } => Self::Full,
            ListError::Map { source, .. } | ListError::Read { source, .. } => source,
        }
    }
}

fn blocklist_entry(entry: &Entry, now: Now) -> BlocklistEntry {
    BlocklistEntry {
        ip: entry.prefix.to_string(),
        added_at: now.wall_of(entry.added_ns),
        expires_at: now.deadline_of(entry.expires_ns),
        hit_count: u32::try_from(entry.hits).unwrap_or(u32::MAX),
    }
}

/// IPv4 first, expired entries included: the dataplane skips them and a push rewrites them.
pub(crate) fn blocklist(
    maps: &mut FirewallMaps,
    list: List,
    now: Now,
    limit: usize,
) -> Result<Vec<BlocklistEntry>, ListError> {
    let entries = list_maps::entries(maps, list)?;
    let rows = entries.iter().take(limit);
    Ok(rows.map(|entry| blocklist_entry(entry, now)).collect())
}

/// The entries a packet still meets, for the lockout check.
pub(crate) fn live_blocks(
    maps: &mut FirewallMaps,
    list: List,
    now: Now,
) -> Result<Vec<BlocklistEntry>, ListError> {
    let entries = list_maps::entries(maps, list)?;
    let live = entries
        .iter()
        .filter(|entry| !now.expired(entry.expires_ns));
    Ok(live.map(|entry| blocklist_entry(entry, now)).collect())
}

pub(crate) fn allowlist(
    maps: &mut FirewallMaps,
    now: Now,
    limit: usize,
) -> Result<Vec<AllowlistEntry>, ListError> {
    let entries = list_maps::entries(maps, List::Allow)?;
    let rows = entries.into_iter().take(limit);
    Ok(rows
        .map(|entry| {
            let row = blocklist_entry(&entry, now);
            AllowlistEntry {
                ip: row.ip,
                added_at: row.added_at,
                expires_at: row.expires_at,
                hit_count: row.hit_count,
                ports: entry.ports,
            }
        })
        .collect())
}

/// The policy and at most 500 rules.
pub(crate) fn port_policies(maps: &FirewallMaps, now: Now) -> Result<PortPolicySnapshot, MapError> {
    let config = port_rules::policy(maps)?;
    let policies = port_rules::rules(maps, now, REPORTED_RULES)?;
    Ok(PortPolicySnapshot {
        config,
        count: policies.len(),
        policies,
    })
}

/// The status carries the rules without their stamps.
pub(crate) fn without_stamps(mut snapshot: PortPolicySnapshot) -> PortPolicySnapshot {
    for rule in &mut snapshot.policies {
        rule.added_at.clear();
        rule.expires_at.clear();
    }
    snapshot
}

fn rule_order(rule: &PortPolicy) -> (u16, &str, &str) {
    (rule.port, &rule.proto, &rule.direction)
}

/// The lists with their hit counters, each in the order of its keys as text. A list that cannot be read is left out.
pub(crate) fn rule_hits(maps: &mut FirewallMaps, now: Now) -> RuleHits {
    let mut hits = RuleHits {
        blocklist: blocklist(maps, List::Block, now, DEFAULT_ENTRIES).unwrap_or_default(),
        allowlist: allowlist(maps, now, DEFAULT_ENTRIES).unwrap_or_default(),
        port_policies: port_rules::rules(maps, now, REPORTED_RULES).unwrap_or_default(),
        egress_blocklist: blocklist(maps, List::Egress, now, DEFAULT_ENTRIES).unwrap_or_default(),
    };
    hits.blocklist.sort_by(|a, b| a.ip.cmp(&b.ip));
    hits.allowlist.sort_by(|a, b| a.ip.cmp(&b.ip));
    hits.egress_blocklist.sort_by(|a, b| a.ip.cmp(&b.ip));
    hits.port_policies
        .sort_by(|a, b| rule_order(a).cmp(&rule_order(b)));
    hits
}

fn protocol(number: u8) -> &'static str {
    match number {
        1 => "ICMP",
        PROTO_TCP => "TCP",
        PROTO_UDP => "UDP",
        58 => "ICMPv6",
        _ => "other",
    }
}

fn state(number: u32) -> &'static str {
    match number {
        abi::CONN_NEW => "new",
        abi::CONN_ESTABLISHED => "established",
        abi::CONN_FIN => "fin",
        abi::CONN_RESET => "rst",
        _ => "unknown",
    }
}

/// Whether the dataplane still takes a flow for open. The table keeps ended flows until it needs their room.
pub(crate) fn is_fresh(proto: u8, last_seen_ns: u64, ktime: u64) -> bool {
    let ttl = if proto == PROTO_TCP {
        abi::CONN_TCP_TTL_NS
    } else {
        abi::CONN_UDP_TTL_NS
    };
    ktime >= last_seen_ns && ktime - last_seen_ns < ttl
}

/// At most `limit` open flows. Either table fills at most half of them while the other one has more.
pub(crate) fn connections(
    maps: &FirewallMaps,
    now: Now,
    limit: usize,
) -> Result<Vec<Connection>, MapError> {
    let mut rows = open_flows(maps.conntrack.as_ref(), now, limit)?;
    if let Some(inbound) = &maps.conntrack_in {
        let mut more = open_flows(inbound.as_ref(), now, limit)?;
        if rows.len() + more.len() > limit {
            rows.truncate((limit / 2).max(limit.saturating_sub(more.len())));
            more.truncate(limit - rows.len());
        }
        rows.extend(more);
    }
    Ok(rows)
}

/// At most `limit` open flows of one table, in map order.
fn open_flows(
    table: &dyn Map<ConnKey, ConnVal>,
    now: Now,
    limit: usize,
) -> Result<Vec<Connection>, MapError> {
    let mut rows = Vec::new();
    table.walk_until(&mut |key, value| {
        if rows.len() >= limit {
            return ControlFlow::Break(());
        }
        if !is_fresh(key.proto, value.last_seen_ns, now.ktime) {
            return ControlFlow::Continue(());
        }
        let (Some(src_ip), Some(dst_ip)) = (key.src.address(), key.dst.address()) else {
            return ControlFlow::Continue(());
        };
        rows.push(Connection {
            src_ip,
            dst_ip,
            src_port: key.src_port.get(),
            dst_port: key.dst_port.get(),
            proto: protocol(key.proto),
            state: state(value.tcp_state),
            first_seen: now.wall_of(value.first_seen_ns),
            last_seen: now.wall_of(value.last_seen_ns),
            packets: value.packets,
            bytes: value.bytes,
        });
        ControlFlow::Continue(())
    })?;
    Ok(rows)
}

/// At most `limit` sources with their byte counts; the rates stay 0.
pub(crate) fn bandwidth(maps: &FirewallMaps, limit: usize) -> Result<Vec<BandwidthRow>, MapError> {
    let mut rows = Vec::new();
    maps.bandwidth.walk_until(&mut |key, value| {
        if rows.len() >= limit {
            return ControlFlow::Break(());
        }
        if let Some(ip) = key.address() {
            rows.push(BandwidthRow {
                ip,
                ingress_bytes: value.ingress_bytes,
                egress_bytes: value.egress_bytes,
                ingress_packets: value.ingress_packets,
                egress_packets: value.egress_packets,
                ingress_bps: 0.0,
                egress_bps: 0.0,
            });
        }
        ControlFlow::Continue(())
    })?;
    Ok(rows)
}

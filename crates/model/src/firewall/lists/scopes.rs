//! The port ranges of allowlist entries: one canonical form, and whether they keep SSH open.

use std::collections::HashMap;

use super::{AllowlistEntry, PortScope, expired};
use crate::{
    Timestamp,
    firewall::{GuardCode, GuardFinding, clip, guard::DEFAULT_SSH_PORT, quoted},
    ip::IpPrefix,
};

/// The ranges one entry holds in the map (`ALLOW_MAX_SCOPES`).
pub(super) const MAX_SCOPES: usize = 8;

/// The order of ranges with the same ends.
const PROTOCOLS: [&str; 3] = ["any", "tcp", "udp"];

/// Checks the scopes and brings them into one order without overlaps.
pub fn normalize_scopes(scopes: &[PortScope]) -> Result<Vec<PortScope>, GuardFinding> {
    let mut by_protocol: [Vec<(u16, u16)>; 3] = Default::default();
    for scope in scopes {
        let (protocol, range) = parse(scope)?;
        by_protocol[protocol].push(range);
    }
    let [any, tcp, udp] = by_protocol.map(union);
    let inside_any = |&(from, to): &(u16, u16)| any.iter().any(|&(lo, hi)| lo <= from && to <= hi);
    let mut ranges: Vec<(u16, u16, usize)> = any.iter().map(|&(from, to)| (from, to, 0)).collect();
    for (protocol, own) in [(1, tcp), (2, udp)] {
        ranges.extend(
            own.iter()
                .filter(|range| !inside_any(range))
                .map(|&(from, to)| (from, to, protocol)),
        );
    }
    ranges.sort_unstable();
    if ranges.len() > MAX_SCOPES {
        return Err(GuardFinding::new(
            GuardCode::AllowlistPortsTooMany,
            format!(
                "an allowlist entry holds at most {MAX_SCOPES} port ranges ({} after merging)",
                ranges.len()
            ),
        ));
    }
    Ok(ranges
        .into_iter()
        .map(|(from, to, protocol)| PortScope {
            proto: PROTOCOLS[protocol].to_owned(),
            from: from.into(),
            to: to.into(),
        })
        .collect())
}

/// The index of the protocol and the ends of the range.
fn parse(scope: &PortScope) -> Result<(usize, (u16, u16)), GuardFinding> {
    let refuse = |reason: String| {
        GuardFinding::new(
            GuardCode::InvalidPorts,
            format!("invalid allowlist ports: {reason}"),
        )
    };
    let name = scope.proto.trim();
    let protocol = PROTOCOLS
        .iter()
        .position(|protocol| name.eq_ignore_ascii_case(protocol))
        .ok_or_else(|| {
            refuse(format!(
                "protocol must be tcp, udp or any (got {})",
                quoted(&scope.proto)
            ))
        })?;
    let port = |value: i64| u16::try_from(value).ok().filter(|&port| port > 0);
    let to = if scope.to == 0 { scope.from } else { scope.to };
    let (Some(from), Some(to)) = (port(scope.from), port(to)) else {
        return Err(refuse(format!(
            "ports must be 1-65535 (got {}-{})",
            scope.from, scope.to
        )));
    };
    if to < from {
        return Err(refuse(format!("range {from}-{to} ends before it starts")));
    }
    Ok((protocol, (from, to)))
}

/// Merges overlapping and adjacent ranges.
fn union(mut ranges: Vec<(u16, u16)>) -> Vec<(u16, u16)> {
    ranges.sort_unstable();
    let mut merged: Vec<(u16, u16)> = Vec::with_capacity(ranges.len());
    for (from, to) in ranges {
        match merged.last_mut() {
            Some((_, end)) if from <= end.saturating_add(1) => *end = to.max(*end),
            _ => merged.push((from, to)),
        }
    }
    merged
}

/// Whether the entry keeps one of the SSH ports reachable for good, whatever else is dropped.
pub fn lockout_escape(entry: &AllowlistEntry, ssh_ports: &[u16]) -> bool {
    let ssh_ports = if ssh_ports.is_empty() {
        &[DEFAULT_SSH_PORT]
    } else {
        ssh_ports
    };
    entry.expires_at.is_none()
        && (entry.ports.is_empty()
            || entry
                .ports
                .iter()
                .any(|scope| ssh_ports.iter().any(|&port| passes_tcp(scope, port))))
}

fn passes_tcp(scope: &PortScope, port: u16) -> bool {
    let protocol = scope.proto.trim();
    let to = if scope.to == 0 { scope.from } else { scope.to };
    (protocol.eq_ignore_ascii_case("tcp") || protocol.eq_ignore_ascii_case("any"))
        && (scope.from..=to).contains(&port.into())
}

/// Every scope is valid, no `/0` entry is scoped, and the live entries of one prefix name the same ports: the map has
/// one value for a prefix, and a union would keep the wider ports open after the narrower entry expired.
pub(in crate::firewall) fn check_allowlist_ports<'a>(
    entries: impl IntoIterator<Item = &'a AllowlistEntry>,
    now: Timestamp,
) -> Result<(), GuardFinding> {
    let mut named: HashMap<IpPrefix, Vec<PortScope>> = HashMap::new();
    for entry in entries {
        let ports = normalize_scopes(&entry.ports).map_err(|finding| {
            let detail = format!("{}: {}", clip(&entry.ip), finding.detail);
            GuardFinding::new(finding.code, detail)
        })?;
        if expired(entry.expires_at, now) {
            continue;
        }
        // An entry that does not parse is refused by the nesting check.
        for prefix in IpPrefix::cover(&entry.ip).unwrap_or_default() {
            if !ports.is_empty() && prefix.length() == 0 {
                return Err(GuardFinding::new(
                    GuardCode::AllowlistWildcardScoped,
                    "0.0.0.0/0 and ::/0 cannot be scoped to ports; use a port rule to open a port to every source",
                ));
            }
            if named
                .insert(prefix, ports.clone())
                .is_some_and(|other| other != ports)
            {
                return Err(GuardFinding::new(
                    GuardCode::InvalidPorts,
                    format!(
                        "invalid allowlist ports: {prefix} is named by two allowlist entries with different ports; \
                         give the prefix one entry"
                    ),
                ));
            }
        }
    }
    Ok(())
}

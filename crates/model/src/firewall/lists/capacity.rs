//! What the list maps hold.

use std::collections::HashSet;

use super::BlocklistEntry;
use crate::{
    firewall::{GuardCode, GuardFinding},
    ip::IpPrefix,
};

/// The prefixes the allowlist holds (`MAX_ALLOWLIST_SIZE`).
pub const ALLOWLIST_CAPACITY: usize = 10_000;
/// The prefixes the ingress blocklist holds (`MAX_BLOCKLIST_SIZE`).
pub const BLOCKLIST_CAPACITY: usize = 100_000;
/// The prefixes of the whole egress list (`MAX_EGRESS_BLOCKLIST`). Single addresses and the `/0` entries share a hash
/// of the same size.
pub const EGRESS_BLOCKLIST_CAPACITY: usize = 100_000;
/// Every other prefix goes to the trie of its family.
pub(super) const SUBNETS_V4: usize = 16_384;
pub(super) const SUBNETS_V6: usize = 8_192;

/// The distinct prefixes the entries take in a map, refused once they pass `capacity`.
pub fn count_list_prefixes<'a>(
    entries: impl IntoIterator<Item = &'a str>,
    capacity: usize,
) -> Result<usize, GuardFinding> {
    let mut distinct = HashSet::new();
    for entry in entries {
        distinct.extend(IpPrefix::cover(entry).map_err(|error| GuardFinding::invalid_ip(&error))?);
        if distinct.len() > capacity {
            return Err(GuardFinding::new(
                GuardCode::IpListFull,
                format!("IP list exceeds map capacity: more than {capacity} entries"),
            ));
        }
    }
    Ok(distinct.len())
}

/// Refuses an egress list that one of its three maps cannot hold.
pub fn check_egress_capacity(entries: &[BlocklistEntry]) -> Result<(), GuardFinding> {
    let (mut hash, mut v4, mut v6) = (HashSet::new(), HashSet::new(), HashSet::new());
    for entry in entries {
        let prefixes =
            IpPrefix::cover(&entry.ip).map_err(|error| GuardFinding::invalid_ip(&error))?;
        for prefix in prefixes {
            let map = if prefix.length() == 0 || prefix.is_single_address() {
                &mut hash
            } else if prefix.address().is_ipv4() {
                &mut v4
            } else {
                &mut v6
            };
            map.insert(prefix);
        }
    }
    for (used, capacity, what) in [
        (hash.len(), EGRESS_BLOCKLIST_CAPACITY, "single addresses"),
        (v4.len(), SUBNETS_V4, "IPv4 prefixes"),
        (v6.len(), SUBNETS_V6, "IPv6 prefixes"),
    ] {
        if used > capacity {
            return Err(GuardFinding::new(
                GuardCode::IpListFull,
                format!("IP list exceeds map capacity: more than {capacity} {what}"),
            ));
        }
    }
    Ok(())
}

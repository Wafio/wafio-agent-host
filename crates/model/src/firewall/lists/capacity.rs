//! What the three egress maps hold.

use std::collections::HashSet;

use super::BlocklistEntry;
use crate::{
    firewall::{GuardCode, GuardFinding},
    ip::IpPrefix,
};

/// Single addresses and the `/0` entries share the egress hash (`MAX_EGRESS_BLOCKLIST`).
pub(super) const HASH: usize = 100_000;
/// Every other prefix goes to the trie of its family.
pub(super) const SUBNETS_V4: usize = 16_384;
pub(super) const SUBNETS_V6: usize = 8_192;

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
        (hash.len(), HASH, "single addresses"),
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

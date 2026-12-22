//! What the address lists close, and the allowlist entries that stay open for the operator.

use super::HostFacts;
use crate::{
    Timestamp,
    firewall::{AllowlistEntry, BlocklistEntry, lists::expired, lockout_escape},
    ip::IpPrefix,
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Family {
    V4,
    V6,
}

impl Family {
    fn of(prefix: IpPrefix) -> Self {
        if prefix.address().is_ipv4() {
            Self::V4
        } else {
            Self::V6
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::V4 => "IPv4",
            Self::V6 => "IPv6",
        }
    }
}

/// The families the live entries of one block list close, IPv4 first.
pub(super) struct Coverage {
    /// Families with a `/0` entry.
    pub wildcards: Vec<Family>,
    /// Families of which the other entries together cover half or more.
    pub halves: Vec<Family>,
}

impl Coverage {
    pub fn of(entries: &[BlocklistEntry], now: Timestamp) -> Self {
        let mut wildcard = [false; 2];
        let mut narrower = Vec::new();
        for entry in entries.iter().filter(|e| !expired(e.expires_at, now)) {
            // An entry that does not parse is refused by the nesting check or by the map write.
            for prefix in IpPrefix::cover(&entry.ip).unwrap_or_default() {
                if prefix.length() == 0 {
                    wildcard[Family::of(prefix) as usize] = true;
                } else {
                    narrower.push(prefix);
                }
            }
        }
        // Host bits of the addresses covered, per family; merged prefixes do not overlap.
        let mut covered = [0_u128; 2];
        for prefix in IpPrefix::merge(narrower) {
            let width = if prefix.address().is_ipv4() { 32 } else { 128 };
            let size = 1_u128
                .checked_shl(u32::from(width - prefix.length()))
                .unwrap_or(u128::MAX);
            let total = &mut covered[Family::of(prefix) as usize];
            *total = total.saturating_add(size);
        }
        let families = |closed: [bool; 2]| {
            [Family::V4, Family::V6]
                .into_iter()
                .filter(|&family| closed[family as usize])
                .collect()
        };
        Self {
            wildcards: families(wildcard),
            halves: families([covered[0] >= 1 << 31, covered[1] >= 1 << 127]),
        }
    }
}

/// Whether an entry of the family keeps SSH open for good. `Some(true)`: only because port 22 is assumed.
pub(super) fn escape(allow: &[&AllowlistEntry], family: Family, host: &HostFacts) -> Option<bool> {
    let assumed = host.assumes_ssh_port();
    let mut scoped_on_assumed_port = None;
    for entry in allow {
        // The agent drops scoped entries that the loaded object cannot match.
        let dropped = !entry.ports.is_empty() && !host.features.allowlist_ports;
        let of_family = || {
            IpPrefix::cover(&entry.ip)
                .is_ok_and(|p| p.first().is_some_and(|&p| Family::of(p) == family))
        };
        if dropped || !lockout_escape(entry, &host.ssh_ports) || !of_family() {
            continue;
        }
        if entry.ports.is_empty() || !assumed {
            return Some(false);
        }
        scoped_on_assumed_port = Some(true);
    }
    scoped_on_assumed_port
}

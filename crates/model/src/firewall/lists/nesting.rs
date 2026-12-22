//! How deep list prefixes may nest for the lookup of the dataplane to reach an entry that decides.

use std::collections::{BTreeMap, BTreeSet};

use super::{AllowlistEntry, BlocklistEntry, expired};
use crate::{
    Timestamp,
    firewall::{GuardCode, GuardFinding},
    ip::IpPrefix,
};

/// The nested prefixes of one list the XDP lookup tries for a packet (`LIST_WALK_MAX`).
pub(super) const WALK_MAX: usize = 4;

/// A prefix after the entries that name it merged.
#[derive(Clone, Copy)]
pub(super) struct Listed {
    /// `None` is permanent.
    pub deadline: Option<Timestamp>,
    /// Scoped to ports, so it says nothing about other ports and ICMP.
    pub scoped: bool,
}

impl Listed {
    fn always_decides(self) -> bool {
        self.deadline.is_none() && !self.scoped
    }
}

/// Refuses lists whose prefixes nest deeper than the dataplane follows.
pub fn check_nesting(
    allow: &[AllowlistEntry],
    block: &[BlocklistEntry],
    now: Timestamp,
) -> Result<(), GuardFinding> {
    check_allow_nesting(allow, now)?;
    check_block_nesting(block, now)
}

pub(in crate::firewall) fn check_allow_nesting<'a>(
    entries: impl IntoIterator<Item = &'a AllowlistEntry>,
    now: Timestamp,
) -> Result<(), GuardFinding> {
    let entries = entries
        .into_iter()
        .map(|entry| (entry.ip.as_str(), entry.expires_at, !entry.ports.is_empty()));
    walk(
        &merge(entries, now)?,
        GuardCode::AllowlistNestingTooDeep,
        "allowlist",
    )
}

pub(in crate::firewall) fn check_block_nesting(
    entries: &[BlocklistEntry],
    now: Timestamp,
) -> Result<(), GuardFinding> {
    let entries = entries
        .iter()
        .map(|entry| (entry.ip.as_str(), entry.expires_at, false));
    walk(
        &merge(entries, now)?,
        GuardCode::BlocklistNestingTooDeep,
        "blocklist",
    )
}

/// Live entries by prefix: the latest deadline wins, permanent above all.
pub(super) fn merge<'a>(
    entries: impl Iterator<Item = (&'a str, Option<Timestamp>, bool)>,
    now: Timestamp,
) -> Result<BTreeMap<IpPrefix, Listed>, GuardFinding> {
    let mut merged = BTreeMap::new();
    for (ip, deadline, scoped) in entries {
        if expired(deadline, now) {
            continue;
        }
        for prefix in IpPrefix::cover(ip).map_err(|error| GuardFinding::invalid_ip(&error))? {
            merged
                .entry(prefix)
                .and_modify(|listed: &mut Listed| {
                    listed.scoped |= scoped;
                    listed.deadline = listed.deadline.zip(deadline).map(|(a, b)| a.max(b));
                })
                .or_insert(Listed { deadline, scoped });
        }
    }
    Ok(merged)
}

/// The lookup goes from the longest prefix to the next shorter one past each entry that does not decide, and gives
/// up after [`WALK_MAX`] entries.
fn walk(
    merged: &BTreeMap<IpPrefix, Listed>,
    code: GuardCode,
    list: &str,
) -> Result<(), GuardFinding> {
    let family = |prefix: &IpPrefix| prefix.address().is_ipv4();
    let lengths: BTreeSet<(bool, u8)> = merged
        .keys()
        .map(|prefix| (family(prefix), prefix.length()))
        .collect();
    for (start, _) in merged.iter().filter(|(_, listed)| !listed.always_decides()) {
        let (mut visited, mut undecided) = (0, 0);
        let reach = (family(start), 0)..=(family(start), start.length());
        for &(_, length) in lengths.range(reach).rev() {
            let outer = IpPrefix::new(start.address(), length);
            let Some(listed) = outer.and_then(|outer| merged.get(&outer)) else {
                continue;
            };
            visited += 1;
            undecided += usize::from(!listed.always_decides());
            if visited > WALK_MAX && undecided >= WALK_MAX {
                return Err(GuardFinding::new(
                    code,
                    format!(
                        "{list} entries nest too deep: {start} is covered by {undecided} expiring or port-scoped \
                         entries before one that decides for every packet; the dataplane checks at most {WALK_MAX} \
                         nested entries per address \u{2014} merge or remove some of them"
                    ),
                ));
            }
            if undecided < visited {
                break;
            }
        }
    }
    Ok(())
}

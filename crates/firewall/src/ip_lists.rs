//! Replaces the allow, block and egress lists by their difference.
//!
//! A replacement is planned in full before the first write, and nothing that stays is ever absent from its map.

use std::{
    collections::{BTreeMap, HashMap},
    time::Duration,
};

use wafio_host_bpf::FirewallMaps;
use wafio_host_model::{
    Timestamp,
    firewall::{
        AllowlistEntry, BlocklistEntry, GuardCode, GuardFinding, PortScope, clip, normalize_scopes,
    },
    ip::IpPrefix,
};

use crate::{
    clock::Now,
    list_maps::{self, List, ListError, NewEntry, Side},
};

#[cfg(test)]
mod tests;

/// The distinct prefixes a desired list may name, all its maps together.
const ALLOW_LIMIT: usize = 10_000;
const BLOCK_LIMIT: usize = 100_000;
const EGRESS_LIMIT: usize = 100_000;
/// A live deadline comes back through the clock offset, so this much difference is the same deadline.
const DEADLINE_SLACK: Duration = Duration::from_secs(1);

/// The lists the desired state carries; `None` leaves the map alone.
#[derive(Clone, Copy, Default)]
pub(crate) struct Desired<'a> {
    pub allow: Option<&'a [AllowlistEntry]>,
    pub block: Option<&'a [BlocklistEntry]>,
    pub egress: Option<&'a [BlocklistEntry]>,
}

/// What a map holds for one prefix.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Held {
    pub deadline: Option<Timestamp>,
    pub ports: Vec<PortScope>,
    pub hits: u64,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct Live {
    pub allow: BTreeMap<IpPrefix, Held>,
    pub block: BTreeMap<IpPrefix, Held>,
    pub egress: BTreeMap<IpPrefix, Held>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Write {
    Put {
        side: Side,
        prefix: IpPrefix,
        deadline: Option<Timestamp>,
        ports: Vec<PortScope>,
        hits: u64,
    },
    Remove {
        side: Side,
        prefix: IpPrefix,
    },
}

/// What has to leave a map before the new keys fit.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Shed {
    pub stale_first: bool,
    pub lapsed_first: bool,
}

/// `None` is permanent.
type Keys = BTreeMap<IpPrefix, Option<Timestamp>>;
type Ports = HashMap<IpPrefix, Vec<PortScope>>;

/// A desired list as map keys.
struct Wanted {
    list: List,
    keys: Keys,
    ports: Ports,
}

struct SidePlan<'a> {
    side: Side,
    wanted: Keys,
    ports: &'a Ports,
    held: BTreeMap<IpPrefix, &'a Held>,
    shed: Shed,
}

fn finding(code: GuardCode, detail: impl Into<String>) -> GuardFinding {
    GuardFinding {
        code,
        detail: detail.into(),
    }
}

fn prefixes(entry: &str) -> Result<Vec<IpPrefix>, GuardFinding> {
    IpPrefix::cover(entry).map_err(|error| finding(GuardCode::InvalidIp, error.to_string()))
}

fn lapsed(deadline: Option<Timestamp>, now: Timestamp) -> bool {
    deadline.is_some_and(|at| at <= now)
}

/// A key named by several entries stays as long as the longest of them asks, a permanent one above all, which is also
/// how the lockout check reads the list. Expired entries are left out.
fn keys<'a>(
    entries: impl Iterator<Item = (&'a str, Option<Timestamp>)>,
    limit: usize,
    now: Timestamp,
) -> Result<Keys, GuardFinding> {
    let mut keys = Keys::new();
    for (entry, deadline) in entries.filter(|&(_, deadline)| !lapsed(deadline, now)) {
        for prefix in prefixes(entry)? {
            keys.entry(prefix)
                .and_modify(|held| *held = held.zip(deadline).map(|(a, b)| a.max(b)))
                .or_insert(deadline);
        }
        if keys.len() > limit {
            let detail = format!("IP list exceeds map capacity: more than {limit} entries");
            return Err(finding(GuardCode::IpListFull, detail));
        }
    }
    Ok(keys)
}

/// The port scopes of each scoped key. Entries that name one prefix must agree.
fn allow_ports(entries: &[AllowlistEntry], now: Timestamp) -> Result<Ports, GuardFinding> {
    let mut seen: HashMap<IpPrefix, Vec<PortScope>> = HashMap::new();
    for entry in entries
        .iter()
        .filter(|entry| !lapsed(entry.expires_at, now))
    {
        let ports = normalize_scopes(&entry.ports).map_err(|error| {
            let detail = format!("{}: {}", clip(&entry.ip), error.detail);
            finding(error.code, detail)
        })?;
        for prefix in prefixes(&entry.ip)? {
            if seen.get(&prefix).is_some_and(|other| *other != ports) {
                let detail = format!(
                    "invalid allowlist ports: {prefix} is named by two allowlist entries with different ports"
                );
                return Err(finding(GuardCode::InvalidPorts, detail));
            }
            if !ports.is_empty() && prefix.length() == 0 {
                return Err(finding(
                    GuardCode::AllowlistWildcardScoped,
                    "0.0.0.0/0 and ::/0 cannot be scoped to ports; use a port rule to open a port to every source",
                ));
            }
            seen.insert(prefix, ports.clone());
        }
    }
    seen.retain(|_, ports| !ports.is_empty());
    Ok(seen)
}

fn resolve(desired: &Desired<'_>, now: Timestamp) -> Result<Vec<Wanted>, GuardFinding> {
    let mut wanted = Vec::new();
    if let Some(entries) = desired.allow {
        let named = entries
            .iter()
            .map(|entry| (entry.ip.as_str(), entry.expires_at));
        wanted.push(Wanted {
            list: List::Allow,
            keys: keys(named, ALLOW_LIMIT, now)?,
            ports: allow_ports(entries, now)?,
        });
    }
    for (list, entries, limit) in [
        (List::Block, desired.block, BLOCK_LIMIT),
        (List::Egress, desired.egress, EGRESS_LIMIT),
    ] {
        if let Some(entries) = entries {
            let named = entries
                .iter()
                .map(|entry| (entry.ip.as_str(), entry.expires_at));
            wanted.push(Wanted {
                list,
                keys: keys(named, limit, now)?,
                ports: Ports::new(),
            });
        }
    }
    Ok(wanted)
}

/// Whether the new keys fit beside the old ones, and if not what may go first. A block map may shed its stale keys,
/// which only loosens. An allowlist sheds only what has lapsed: removing a live entry first could leave the way in
/// absent for a moment, so such a replacement is refused.
pub(crate) fn room(
    side: Side,
    capacity: u32,
    held: &BTreeMap<IpPrefix, &Held>,
    wanted: &Keys,
    now: Timestamp,
) -> Result<Shed, GuardFinding> {
    let new = wanted.keys().filter(|key| !held.contains_key(key)).count();
    let stale = held.iter().filter(|(key, _)| !wanted.contains_key(key));
    let lapsed = stale
        .clone()
        .filter(|(_, held)| lapsed(held.deadline, now))
        .count();
    let stale = stale.count();
    let allow = side.list() == List::Allow;
    let fits = |kept: usize| kept + new <= capacity as usize;
    let shed = if fits(held.len()) {
        Shed::default()
    } else if allow && fits(held.len() - lapsed) {
        Shed {
            lapsed_first: true,
            ..Shed::default()
        }
    } else if !allow && fits(held.len() - stale) {
        Shed {
            stale_first: true,
            ..Shed::default()
        }
    } else {
        let detail = format!(
            "IP list update not applied: the {} holds {} entries ({stale} stale, {lapsed} lapsed) and needs room for \
             {new} new ones (capacity {capacity})",
            side.name(),
            held.len()
        );
        return Err(finding(GuardCode::IpListBatch, detail));
    };
    Ok(shed)
}

fn side_plans<'a>(
    wanted: &'a [Wanted],
    live: &'a Live,
    capacity: &mut dyn FnMut(Side) -> u32,
    now: Timestamp,
) -> Result<Vec<SidePlan<'a>>, GuardFinding> {
    let mut plans = Vec::new();
    for side in Side::ALL {
        let Some(list) = wanted.iter().find(|wanted| wanted.list == side.list()) else {
            continue;
        };
        let live = match list.list {
            List::Allow => &live.allow,
            List::Block => &live.block,
            List::Egress => &live.egress,
        };
        let here = |prefix: &IpPrefix| Side::of(list.list, *prefix) == side;
        let keys: Keys = list
            .keys
            .iter()
            .filter(|(key, _)| here(key))
            .map(|(&key, &deadline)| (key, deadline))
            .collect();
        let held: BTreeMap<_, _> = live
            .iter()
            .filter(|(key, _)| here(key))
            .map(|(&key, held)| (key, held))
            .collect();
        let capacity = capacity(side);
        if capacity == 0 && side.list() == List::Egress && !keys.is_empty() {
            return Err(finding(
                GuardCode::DataplaneOutdated,
                ListError::EgressSubnetsMissing.to_string(),
            ));
        }
        let shed = room(side, capacity, &held, &keys, now)?;
        plans.push(SidePlan {
            side,
            wanted: keys,
            ports: &list.ports,
            held,
            shed,
        });
    }
    Ok(plans)
}

impl SidePlan<'_> {
    /// The keys that are not wanted, or only those of them that lapsed.
    fn removals(&self, only_lapsed: Option<bool>, now: Timestamp) -> impl Iterator<Item = Write> {
        let stale = self
            .held
            .iter()
            .filter(|(key, _)| !self.wanted.contains_key(key));
        stale
            .filter(move |(_, held)| {
                only_lapsed.is_none_or(|want| lapsed(held.deadline, now) == want)
            })
            .map(|(&prefix, _)| Write::Remove {
                side: self.side,
                prefix,
            })
    }

    /// The keys that are new or whose deadline or ports changed.
    fn puts(&self) -> impl Iterator<Item = Write> {
        self.wanted.iter().filter_map(|(&prefix, &deadline)| {
            let ports = self.ports.get(&prefix).cloned().unwrap_or_default();
            let held = self.held.get(&prefix);
            let same = held
                .is_some_and(|held| same_deadline(held.deadline, deadline) && held.ports == ports);
            (!same).then(|| Write::Put {
                side: self.side,
                prefix,
                deadline,
                ports,
                hits: held.map_or(0, |held| held.hits),
            })
        })
    }
}

fn same_deadline(held: Option<Timestamp>, wanted: Option<Timestamp>) -> bool {
    match (held, wanted) {
        (Some(a), Some(b)) => {
            a.saturating_since(b) < DEADLINE_SLACK && b.saturating_since(a) < DEADLINE_SLACK
        }
        (None, None) => true,
        _ => false,
    }
}

/// The writes, in order: what a map has to shed to fit, every addition and change (allowlist first), the stale block
/// and egress keys, and the stale allowlist keys last. A block that stays never meets a hole in the allowlist, and an
/// allowlist entry that moves is added before its predecessor goes.
pub(crate) fn plan(
    desired: &Desired<'_>,
    live: &Live,
    mut capacity: impl FnMut(Side) -> u32,
    now: Timestamp,
) -> Result<Vec<Write>, GuardFinding> {
    let wanted = resolve(desired, now)?;
    let plans = side_plans(&wanted, live, &mut capacity, now)?;
    let allow = |plan: &&SidePlan<'_>| plan.side.list() == List::Allow;
    let mut writes = Vec::new();
    for plan in &plans {
        if plan.shed.lapsed_first {
            writes.extend(plan.removals(Some(true), now));
        }
        if plan.shed.stale_first {
            writes.extend(plan.removals(None, now));
        }
    }
    writes.extend(plans.iter().flat_map(SidePlan::puts));
    for plan in plans
        .iter()
        .filter(|plan| !allow(plan) && !plan.shed.stale_first)
    {
        writes.extend(plan.removals(None, now));
    }
    for plan in plans.iter().filter(allow) {
        let left = plan.shed.lapsed_first.then_some(false);
        writes.extend(plan.removals(left, now));
    }
    Ok(writes)
}

/// What the maps of the desired lists hold now.
pub(crate) fn live(
    maps: &mut FirewallMaps,
    desired: &Desired<'_>,
    now: Now,
) -> Result<Live, ListError> {
    let mut held = |list: List, wanted: bool| -> Result<BTreeMap<IpPrefix, Held>, ListError> {
        if !wanted {
            return Ok(BTreeMap::new());
        }
        let entries = list_maps::entries(maps, list)?;
        Ok(entries
            .into_iter()
            .map(|entry| {
                let held = Held {
                    deadline: now.deadline_of(entry.expires_ns),
                    ports: entry.ports,
                    hits: entry.hits,
                };
                (entry.prefix, held)
            })
            .collect())
    };
    Ok(Live {
        allow: held(List::Allow, desired.allow.is_some())?,
        block: held(List::Block, desired.block.is_some())?,
        egress: held(List::Egress, desired.egress.is_some())?,
    })
}

/// Stops at the first write that fails; the caller restores its snapshot.
pub(crate) fn execute(
    maps: &mut FirewallMaps,
    writes: &[Write],
    now: Now,
) -> Result<(), (Side, ListError)> {
    for write in writes {
        match write {
            Write::Put {
                side,
                prefix,
                deadline,
                ports,
                hits,
            } => {
                let entry = NewEntry {
                    prefix: *prefix,
                    added_ns: now.ktime,
                    expires_ns: now.expires_ns(*deadline),
                    ports,
                    hits: Some(*hits),
                };
                list_maps::put(maps, side.list(), &entry).map_err(|error| (*side, error))?;
            }
            // A key that is already gone is what the removal wanted.
            Write::Remove { side, prefix } => {
                list_maps::remove(maps, side.list(), *prefix).map_err(|error| (*side, error))?;
            }
        }
    }
    Ok(())
}

//! Writes the country ranges, the mode record and the interface subnets, in an order that never drops a source the
//! old or the new policy lets through.

use std::collections::{BTreeMap, BTreeSet};

use wafio_host_bpf::{FirewallMaps, MapError, abi};
use wafio_host_model::{
    firewall::{GeoMode, GuardCode, GuardFinding, geo_ranges_fit},
    ip::IpPrefix,
};

use crate::{geo_plan::Failure, tries::Tries};

#[cfg(test)]
mod tests;

/// The ranges of the tries with their values, `GEO_CIDR_BLOCKED` or `GEO_CIDR_ALLOWED`.
pub(crate) type Ranges = BTreeMap<IpPrefix, u8>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GeoWrite {
    Mode(abi::GeoConfig),
    Put(IpPrefix, u8),
    Remove(IpPrefix),
}

/// What a replacement of the ranges writes, and how many ranges of each family it leaves.
#[derive(Debug)]
pub(crate) struct Replacement {
    pub writes: Vec<GeoWrite>,
    pub v4: usize,
    pub v6: usize,
}

/// The writes that turn `existing` into `desired` and set the mode record, when the objects have one (`has_mode`):
///
/// - to allow: the ranges first (block mode ignores allowed ranges), then the mode, then the old ranges go, so an
///   allowed source is never unlisted while allow mode is on;
/// - to block: the mode first (allowed ranges then mean nothing), then the blocked ranges, then the old ones go.
///
/// When old and new ranges do not fit a trie together, the old ones go before the new are written: blocked ranges
/// vanish early, a moment of fail-open, and allowed ranges of a country that leaves the list early.
pub(crate) fn plan_sync(
    existing: &Ranges,
    desired: &Ranges,
    record: abi::GeoConfig,
    has_mode: bool,
    capacity: usize,
) -> Vec<GeoWrite> {
    let new = desired.keys().filter(|range| !existing.contains_key(range));
    let (v4, v6): (Vec<&IpPrefix>, Vec<&IpPrefix>) = existing
        .keys()
        .chain(new)
        .partition(|range| range.address().is_ipv4());
    let fits = v4.len() <= capacity && v6.len() <= capacity;
    let puts = desired
        .iter()
        .filter(|&(range, value)| existing.get(range) != Some(value))
        .map(|(&range, &value)| GeoWrite::Put(range, value));
    let drops = existing
        .keys()
        .filter(|range| !desired.contains_key(range))
        .map(|&range| GeoWrite::Remove(range));
    let mode = has_mode.then_some(GeoWrite::Mode(record)).into_iter();
    let allow = record.mode == abi::GEO_MODE_ALLOW;
    match (allow, fits) {
        (true, true) => puts.chain(mode).chain(drops).collect(),
        (true, false) => drops.chain(puts).chain(mode).collect(),
        (false, true) => mode.chain(puts).chain(drops).collect(),
        (false, false) => mode.chain(drops).chain(puts).collect(),
    }
}

/// Replaces the ranges by `prefixes`, merged, with the value of `mode`. `current` is the mode record, `None` when the
/// objects have none. Entering allow mode stamps `ktime`; staying in it keeps the stamp, so that connections opened
/// before the first switch stay exempt across list changes.
pub(crate) fn plan_ranges(
    existing: &Ranges,
    current: Option<abi::GeoConfig>,
    mode: GeoMode,
    prefixes: Vec<IpPrefix>,
    ktime: u64,
    capacity: usize,
) -> Result<Replacement, Failure> {
    let allow = mode == GeoMode::Allow;
    if allow && current.is_none() {
        return Err(unsupported_allow());
    }
    let (v4, v6) = geo_ranges_fit(prefixes)?;
    let (value, record) = if allow {
        let live = current.unwrap_or_default();
        let record = if live.mode == abi::GEO_MODE_ALLOW {
            live
        } else {
            abi::GeoConfig {
                mode: abi::GEO_MODE_ALLOW,
                allow_since_ns: ktime,
                ..abi::GeoConfig::default()
            }
        };
        (abi::GEO_CIDR_ALLOWED, record)
    } else {
        (abi::GEO_CIDR_BLOCKED, abi::GeoConfig::default())
    };
    let desired: Ranges = v4.iter().chain(&v6).map(|&range| (range, value)).collect();
    Ok(Replacement {
        writes: plan_sync(existing, &desired, record, current.is_some(), capacity),
        v4: v4.len(),
        v6: v6.len(),
    })
}

pub(crate) fn unsupported_allow() -> Failure {
    Failure::from(GuardFinding {
        code: GuardCode::GeoAllowUnsupported,
        detail: "the attached eBPF objects predate geo allow mode; update the host agent and its eBPF objects together"
            .to_owned(),
    })
}

fn tries(maps: &mut FirewallMaps) -> Tries<'_, u8> {
    Tries {
        v4: maps.geo_cidr4.as_mut(),
        v6: maps.geo_cidr6.as_mut(),
    }
}

pub(crate) fn read_ranges(maps: &mut FirewallMaps) -> Result<Ranges, MapError> {
    let mut ranges = Ranges::new();
    tries(maps).walk(&mut |range, &value| {
        ranges.insert(range, value);
    })?;
    Ok(ranges)
}

/// `None` when the objects have no mode record.
pub(crate) fn read_record(maps: &FirewallMaps) -> Result<Option<abi::GeoConfig>, MapError> {
    maps.geo_config
        .as_ref()
        .map(|map| Ok(map.get(&0)?.unwrap_or_default()))
        .transpose()
}

/// Block when the objects have no mode record or it cannot be read.
pub(crate) fn live_mode(maps: &FirewallMaps) -> GeoMode {
    match read_record(maps) {
        Ok(Some(record)) if record.mode == abi::GEO_MODE_ALLOW => GeoMode::Allow,
        _ => GeoMode::Block,
    }
}

pub(crate) fn capacity(maps: &FirewallMaps) -> usize {
    maps.geo_cidr4.capacity().min(maps.geo_cidr6.capacity()) as usize
}

/// Stops at the first write that fails.
pub(crate) fn execute(
    maps: &mut FirewallMaps,
    writes: &[GeoWrite],
) -> Result<(), (Option<IpPrefix>, MapError)> {
    for write in writes {
        match *write {
            GeoWrite::Mode(record) => {
                if let Some(map) = maps.geo_config.as_mut() {
                    map.insert(&0, &record).map_err(|error| (None, error))?;
                }
            }
            GeoWrite::Put(range, value) => {
                tries(maps)
                    .insert(range, &value)
                    .map_err(|error| (Some(range), error))?;
            }
            GeoWrite::Remove(range) => {
                tries(maps)
                    .remove(range)
                    .map_err(|error| (Some(range), error))?;
            }
        }
    }
    Ok(())
}

/// Makes the local tables hold the subnets of the interface, adding before removing: allow mode admits a private UDP
/// source only from them. Objects without the tables ignore it.
pub(crate) fn set_local_subnets(
    maps: &mut FirewallMaps,
    subnets: &[IpPrefix],
) -> Result<(), String> {
    let (Some(v4), Some(v6)) = (maps.geo_local4.as_mut(), maps.geo_local6.as_mut()) else {
        return Ok(());
    };
    let mut local = Tries {
        v4: v4.as_mut(),
        v6: v6.as_mut(),
    };
    let wanted: BTreeSet<IpPrefix> = subnets.iter().copied().collect();
    let room = local.capacity(false).min(local.capacity(true)) as usize;
    if wanted.len() > room {
        return Err(format!(
            "{} interface subnets exceed the {room} the geo local table holds",
            wanted.len()
        ));
    }
    let mut held = BTreeSet::new();
    local
        .walk(&mut |subnet, _| {
            held.insert(subnet);
        })
        .map_err(|error| error.to_string())?;
    for &subnet in wanted.difference(&held) {
        local
            .insert(subnet, &1)
            .map_err(|error| error.to_string())?;
    }
    for &subnet in held.difference(&wanted) {
        local.remove(subnet).map_err(|error| error.to_string())?;
    }
    Ok(())
}

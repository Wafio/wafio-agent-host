//! Reads the state of the maps before a change and writes it back after a failed one.

use std::collections::HashSet;
use std::hash::Hash;

use wafio_host_bpf::{FirewallMaps, Map, MapError, abi};
use wafio_host_model::firewall::GeoDegraded;

use crate::{
    dataplane::Dataplane,
    geo_maps::{self, GeoSnapshot},
};

#[cfg(test)]
mod tests;

type Entries<K, V> = Vec<(K, V)>;

/// The entries of the maps an apply writes, without the country ranges. A config slot is the entry at key 0.
#[derive(Default)]
struct Tables {
    config: Entries<u32, abi::GlobalConfig>,
    rate: Entries<u32, abi::RateConfig>,
    anomaly: Entries<u32, abi::AnomalyConfig>,
    port_scan: Entries<u32, abi::PortScanConfig>,
    port_policy_config: Entries<u32, abi::PortPolicyConfig>,
    allow4: Entries<abi::Prefix4Key, abi::AllowVal>,
    allow6: Entries<abi::Prefix6Key, abi::AllowVal>,
    block4: Entries<abi::Prefix4Key, abi::BlockVal>,
    block6: Entries<abi::Prefix6Key, abi::BlockVal>,
    egress_hash: Entries<abi::IpKey, abi::IpListVal>,
    egress4: Entries<abi::Prefix4Key, abi::IpListVal>,
    egress6: Entries<abi::Prefix6Key, abi::IpListVal>,
    countries: Entries<u16, abi::GeoCountryVal>,
    ports: Entries<abi::PortPolicyKey, abi::PortPolicyVal>,
}

/// Everything an apply writes, the status fields among it. The connection table and the jail are not part of a desired
/// state.
pub(crate) struct Saved {
    tables: Tables,
    geo: GeoSnapshot,
    geo_degraded: Option<GeoDegraded>,
    scoped_skipped: usize,
}

fn entries<K: Copy, V: Copy>(map: &dyn Map<K, V>) -> Result<Entries<K, V>, MapError> {
    let mut found = Vec::new();
    map.for_each(&mut |key, value| found.push((*key, *value)))?;
    Ok(found)
}

/// A map the objects lack holds nothing.
fn optional<K: Copy, V: Copy>(map: &Option<Box<dyn Map<K, V>>>) -> Result<Entries<K, V>, MapError> {
    map.as_deref().map_or_else(|| Ok(Vec::new()), entries)
}

fn slot<V>(map: &dyn Map<u32, V>) -> Result<Entries<u32, V>, MapError> {
    Ok(map.get(&0)?.map(|value| (0, value)).into_iter().collect())
}

pub(crate) fn capture(dataplane: &mut Dataplane) -> Result<Saved, MapError> {
    let geo = geo_maps::capture(&mut dataplane.maps, &dataplane.geo)?;
    let maps = &dataplane.maps;
    let tables = Tables {
        config: slot(maps.config.as_ref())?,
        rate: slot(maps.rate_config.as_ref())?,
        anomaly: slot(maps.anomaly_config.as_ref())?,
        port_scan: slot(maps.port_scan_config.as_ref())?,
        port_policy_config: slot(maps.port_policy_config.as_ref())?,
        allow4: optional(&maps.allow4)?,
        allow6: optional(&maps.allow6)?,
        block4: optional(&maps.block4)?,
        block6: optional(&maps.block6)?,
        egress_hash: entries(maps.egress_blocklist.as_ref())?,
        egress4: optional(&maps.egress_subnet4)?,
        egress6: optional(&maps.egress_subnet6)?,
        countries: entries(maps.geo_blocked.as_ref())?,
        ports: entries(maps.port_policy.as_ref())?,
    };
    Ok(Saved {
        tables,
        geo,
        geo_degraded: dataplane.geo_degraded.clone(),
        scoped_skipped: dataplane.scoped_skipped,
    })
}

/// The failures of one restore, a line a map; it goes on past each of them.
#[derive(Default)]
struct Failures(Vec<String>);

impl Failures {
    fn count(&mut self, what: &str, name: &str, first: Option<MapError>, failed: usize) {
        if let Some(error) = first {
            self.0.push(format!(
                "rollback {what} {name}: {error} ({failed} entries failed)"
            ));
        }
    }

    /// Returns the entries the map refused.
    fn put<K: Copy, V: Copy>(
        &mut self,
        map: &mut dyn Map<K, V>,
        name: &str,
        entries: &[(K, V)],
    ) -> Entries<K, V> {
        let mut refused = Vec::new();
        let mut first = None;
        for &(key, value) in entries {
            if let Err(error) = map.insert(&key, &value) {
                first.get_or_insert(error);
                refused.push((key, value));
            }
        }
        self.count("restore", name, first, refused.len());
        refused
    }

    fn put_optional<K: Copy, V: Copy>(
        &mut self,
        map: &mut Option<Box<dyn Map<K, V>>>,
        name: &str,
        entries: &[(K, V)],
    ) -> Entries<K, V> {
        match map.as_deref_mut() {
            Some(map) => self.put(map, name, entries),
            None => {
                if !entries.is_empty() {
                    self.0.push(format!("rollback map {name} unavailable"));
                }
                entries.to_vec()
            }
        }
    }

    /// Removes what the map holds and `saved` does not, the keys `early` selects first.
    fn clear<K: Copy + Eq + Hash, V: Copy>(
        &mut self,
        map: &mut dyn Map<K, V>,
        name: &str,
        saved: &[(K, V)],
        early: impl Fn(&V) -> bool,
    ) {
        let kept: HashSet<K> = saved.iter().map(|(key, _)| *key).collect();
        let live = match entries(map) {
            Ok(live) => live,
            Err(error) => {
                self.0.push(format!("rollback clear {name}: {error}"));
                return;
            }
        };
        let added = |want: bool| {
            live.iter()
                .filter(|(key, value)| !kept.contains(key) && early(value) == want)
                .map(|(key, _)| *key)
                .collect::<Vec<_>>()
        };
        let mut first = None;
        let mut failed = 0;
        for key in added(true).into_iter().chain(added(false)) {
            if let Err(error) = map.remove(&key) {
                first.get_or_insert(error);
                failed += 1;
            }
        }
        self.count("clear", name, first, failed);
    }

    fn clear_optional<K: Copy + Eq + Hash, V: Copy>(
        &mut self,
        map: &mut Option<Box<dyn Map<K, V>>>,
        name: &str,
        saved: &[(K, V)],
    ) {
        if let Some(map) = map.as_deref_mut() {
            self.clear(map, name, saved, |_| false);
        }
    }
}

/// Writes every saved entry back before any added one is removed: the allowlist and the port rules first (they let
/// traffic in), then the block lists and the switches. Then the country ranges, and only then the added keys go, the
/// allow rules and the allowlist last. An entry refused at first, such as one the added keys left no room for, is
/// written again at the end.
pub(crate) fn restore(dataplane: &mut Dataplane, saved: Saved) -> Result<(), Vec<String>> {
    let maps = &mut dataplane.maps;
    let tables = &saved.tables;
    let refused = write_saved(maps, tables, &mut Failures::default());
    let mut failures = Failures::default();
    if let Err(error) = geo_maps::restore(maps, &mut dataplane.geo, saved.geo) {
        failures.0.push(error);
    }

    failures.clear_optional(&mut maps.block4, "block4", &tables.block4);
    failures.clear_optional(&mut maps.block6, "block6", &tables.block6);
    let egress = maps.egress_blocklist.as_mut();
    failures.clear(egress, "egress_blocklist", &tables.egress_hash, |_| false);
    failures.clear_optional(&mut maps.egress_subnet4, "egress_subnet4", &tables.egress4);
    failures.clear_optional(&mut maps.egress_subnet6, "egress_subnet6", &tables.egress6);
    let countries = maps.geo_blocked.as_mut();
    failures.clear(countries, "geo_blocked", &tables.countries, |_| false);
    let ports = maps.port_policy.as_mut();
    failures.clear(ports, "port_policy", &tables.ports, |rule| {
        rule.action != abi::ACTION_ALLOW
    });
    failures.clear_optional(&mut maps.allow4, "allow4", &tables.allow4);
    failures.clear_optional(&mut maps.allow6, "allow6", &tables.allow6);

    write_saved(maps, &refused, &mut failures);
    dataplane.geo_degraded = saved.geo_degraded;
    dataplane.scoped_skipped = saved.scoped_skipped;

    if failures.0.is_empty() {
        Ok(())
    } else {
        Err(failures.0)
    }
}

/// Returns the entries that were not written.
fn write_saved(maps: &mut FirewallMaps, saved: &Tables, failures: &mut Failures) -> Tables {
    let mut ports = saved.ports.clone();
    ports.sort_by_key(|(_, rule)| rule.action != abi::ACTION_ALLOW);
    // Fields are written in the order of this literal.
    Tables {
        allow4: failures.put_optional(&mut maps.allow4, "allow4", &saved.allow4),
        allow6: failures.put_optional(&mut maps.allow6, "allow6", &saved.allow6),
        ports: failures.put(maps.port_policy.as_mut(), "port_policy", &ports),
        block4: failures.put_optional(&mut maps.block4, "block4", &saved.block4),
        block6: failures.put_optional(&mut maps.block6, "block6", &saved.block6),
        egress_hash: failures.put(
            maps.egress_blocklist.as_mut(),
            "egress_blocklist",
            &saved.egress_hash,
        ),
        egress4: failures.put_optional(&mut maps.egress_subnet4, "egress_subnet4", &saved.egress4),
        egress6: failures.put_optional(&mut maps.egress_subnet6, "egress_subnet6", &saved.egress6),
        countries: failures.put(maps.geo_blocked.as_mut(), "geo_blocked", &saved.countries),
        port_scan: failures.put(
            maps.port_scan_config.as_mut(),
            "portscan_config",
            &saved.port_scan,
        ),
        rate: failures.put(maps.rate_config.as_mut(), "rate_config", &saved.rate),
        anomaly: failures.put(
            maps.anomaly_config.as_mut(),
            "anomaly_config",
            &saved.anomaly,
        ),
        config: failures.put(maps.config.as_mut(), "config", &saved.config),
        port_policy_config: failures.put(
            maps.port_policy_config.as_mut(),
            "port_policy_config",
            &saved.port_policy_config,
        ),
    }
}

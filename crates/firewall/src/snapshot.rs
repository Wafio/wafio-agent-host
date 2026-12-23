//! Reads the state of the maps before a change and writes it back after a failed one.

use std::collections::HashSet;
use std::hash::Hash;

use wafio_host_bpf::{FirewallMaps, Map, MapError, abi};

use crate::geo_maps::{self, GeoRecord, GeoSnapshot};

#[cfg(test)]
mod tests;

type Entries<K, V> = Vec<(K, V)>;

/// Everything an apply writes. The connection table and the jail are not part of a desired state.
pub(crate) struct Saved {
    config: Option<abi::GlobalConfig>,
    rate: Option<abi::RateConfig>,
    anomaly: Option<abi::AnomalyConfig>,
    port_scan: Option<abi::PortScanConfig>,
    port_policy_config: Option<abi::PortPolicyConfig>,
    allow4: Entries<abi::Prefix4Key, abi::AllowVal>,
    allow6: Entries<abi::Prefix6Key, abi::AllowVal>,
    block4: Entries<abi::Prefix4Key, abi::BlockVal>,
    block6: Entries<abi::Prefix6Key, abi::BlockVal>,
    egress_hash: Entries<abi::IpKey, abi::IpListVal>,
    egress4: Entries<abi::Prefix4Key, abi::IpListVal>,
    egress6: Entries<abi::Prefix6Key, abi::IpListVal>,
    countries: Entries<u16, abi::GeoCountryVal>,
    ports: Entries<abi::PortPolicyKey, abi::PortPolicyVal>,
    geo: GeoSnapshot,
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

pub(crate) fn capture(maps: &mut FirewallMaps, record: &GeoRecord) -> Result<Saved, MapError> {
    Ok(Saved {
        geo: geo_maps::capture(maps, record)?,
        config: maps.config.get(&0)?,
        rate: maps.rate_config.get(&0)?,
        anomaly: maps.anomaly_config.get(&0)?,
        port_scan: maps.port_scan_config.get(&0)?,
        port_policy_config: maps.port_policy_config.get(&0)?,
        allow4: optional(&maps.allow4)?,
        allow6: optional(&maps.allow6)?,
        block4: optional(&maps.block4)?,
        block6: optional(&maps.block6)?,
        egress_hash: entries(maps.egress_blocklist.as_ref())?,
        egress4: optional(&maps.egress_subnet4)?,
        egress6: optional(&maps.egress_subnet6)?,
        countries: entries(maps.geo_blocked.as_ref())?,
        ports: entries(maps.port_policy.as_ref())?,
    })
}

/// The failures of one restore; it goes on past each of them.
#[derive(Default)]
struct Failures(Vec<String>);

impl Failures {
    fn put<K, V>(&mut self, map: &mut dyn Map<K, V>, name: &str, entries: &[(K, V)]) {
        for (key, value) in entries {
            if let Err(error) = map.insert(key, value) {
                self.0.push(format!("rollback restore {name}: {error}"));
                return;
            }
        }
    }

    fn put_optional<K, V>(
        &mut self,
        map: &mut Option<Box<dyn Map<K, V>>>,
        name: &str,
        entries: &[(K, V)],
    ) {
        match map.as_deref_mut() {
            Some(map) => self.put(map, name, entries),
            None if entries.is_empty() => {}
            None => self.0.push(format!("rollback map {name} unavailable")),
        }
    }

    fn put_slot<V>(&mut self, map: &mut dyn Map<u32, V>, name: &str, value: Option<&V>) {
        if let Some(value) = value
            && let Err(error) = map.insert(&0, value)
        {
            self.0.push(format!("rollback restore {name}: {error}"));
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
        for key in added(true).into_iter().chain(added(false)) {
            if let Err(error) = map.remove(&key) {
                self.0.push(format!("rollback clear {name}: {error}"));
                return;
            }
        }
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
/// allow rules and the allowlist last.
pub(crate) fn restore(
    maps: &mut FirewallMaps,
    record: &mut GeoRecord,
    saved: Saved,
) -> Result<(), Vec<String>> {
    let mut failures = Failures::default();
    write_saved(maps, &saved, &mut failures);
    if let Err(error) = geo_maps::restore(maps, record, saved.geo) {
        failures.0.push(error);
    }

    failures.clear_optional(&mut maps.block4, "block4", &saved.block4);
    failures.clear_optional(&mut maps.block6, "block6", &saved.block6);
    let egress = maps.egress_blocklist.as_mut();
    failures.clear(egress, "egress_blocklist", &saved.egress_hash, |_| false);
    failures.clear_optional(&mut maps.egress_subnet4, "egress_subnet4", &saved.egress4);
    failures.clear_optional(&mut maps.egress_subnet6, "egress_subnet6", &saved.egress6);
    let countries = maps.geo_blocked.as_mut();
    failures.clear(countries, "geo_blocked", &saved.countries, |_| false);
    let ports = maps.port_policy.as_mut();
    failures.clear(ports, "port_policy", &saved.ports, |rule| {
        rule.action != abi::ACTION_ALLOW
    });
    failures.clear_optional(&mut maps.allow4, "allow4", &saved.allow4);
    failures.clear_optional(&mut maps.allow6, "allow6", &saved.allow6);

    if failures.0.is_empty() {
        Ok(())
    } else {
        Err(failures.0)
    }
}

fn write_saved(maps: &mut FirewallMaps, saved: &Saved, failures: &mut Failures) {
    failures.put_optional(&mut maps.allow4, "allow4", &saved.allow4);
    failures.put_optional(&mut maps.allow6, "allow6", &saved.allow6);
    let (allows, others): (Vec<_>, Vec<_>) = saved
        .ports
        .iter()
        .copied()
        .partition(|(_, rule)| rule.action == abi::ACTION_ALLOW);
    let ports = maps.port_policy.as_mut();
    failures.put(ports, "port_policy", &allows);
    failures.put(ports, "port_policy", &others);
    failures.put_optional(&mut maps.block4, "block4", &saved.block4);
    failures.put_optional(&mut maps.block6, "block6", &saved.block6);
    let egress = maps.egress_blocklist.as_mut();
    failures.put(egress, "egress_blocklist", &saved.egress_hash);
    failures.put_optional(&mut maps.egress_subnet4, "egress_subnet4", &saved.egress4);
    failures.put_optional(&mut maps.egress_subnet6, "egress_subnet6", &saved.egress6);
    failures.put(maps.geo_blocked.as_mut(), "geo_blocked", &saved.countries);
    let port_scan = maps.port_scan_config.as_mut();
    failures.put_slot(port_scan, "portscan_config", saved.port_scan.as_ref());
    let rate = maps.rate_config.as_mut();
    failures.put_slot(rate, "rate_config", saved.rate.as_ref());
    let anomaly = maps.anomaly_config.as_mut();
    failures.put_slot(anomaly, "anomaly_config", saved.anomaly.as_ref());
    failures.put_slot(maps.config.as_mut(), "config", saved.config.as_ref());
    let policy = maps.port_policy_config.as_mut();
    failures.put_slot(
        policy,
        "port_policy_config",
        saved.port_policy_config.as_ref(),
    );
}

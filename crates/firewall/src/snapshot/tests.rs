//! The order of a restore, and what it reports when it cannot write.

use wafio_host_bpf::fake::FakeMap;
use wafio_host_model::{
    firewall::{GeoDegraded, GeoMode, PortPolicy},
    ip::IpPrefix,
};

use super::*;
use crate::{
    geo_apply::GeoDataplane,
    geo_maps::{GeoMaps, GeoRecord},
    list_maps::{self, List, NewEntry},
    port_rules,
    test_support::{Watcher, dataplane, geo_dump, now, policy_dump},
};

fn prefix(address: &str) -> IpPrefix {
    IpPrefix::cover(address).unwrap()[0]
}

fn list(maps: &mut FirewallMaps, list: List, address: &str) {
    let entry = NewEntry {
        prefix: prefix(address),
        added_ns: now().ktime,
        expires_ns: 0,
        ports: &[],
        hits: Some(0),
    };
    list_maps::put(maps, list, &entry).unwrap();
}

fn rule(maps: &mut FirewallMaps, port: u16, action: &str) {
    let rule = PortPolicy {
        port,
        proto: "tcp".to_owned(),
        direction: "ingress".to_owned(),
        action: action.to_owned(),
        ..PortPolicy::default()
    };
    port_rules::put(maps, &rule, now()).unwrap();
}

const ALLOWED: [&str; 3] = ["203.0.113.7", "203.0.113.8", "203.0.113.9"];
const BLOCKED: [&str; 3] = ["192.0.2.1", "192.0.2.2", "192.0.2.3"];
const PORTS: [u16; 3] = [22, 80, 443];

/// Three entries a map before a change, their snapshot, and after it three other ones.
fn changed() -> (Dataplane, Saved) {
    let mut dataplane = dataplane();
    let maps = &mut dataplane.maps;
    for address in ALLOWED {
        list(maps, List::Allow, address);
    }
    for address in BLOCKED {
        list(maps, List::Block, address);
    }
    for port in PORTS {
        rule(maps, port, "allow");
    }
    let saved = capture(&mut dataplane).unwrap();

    let maps = &mut dataplane.maps;
    for address in ALLOWED {
        list_maps::remove(maps, List::Allow, prefix(address)).unwrap();
    }
    for address in BLOCKED {
        list_maps::remove(maps, List::Block, prefix(address)).unwrap();
    }
    for port in PORTS {
        let key = port_rules::resolve(
            &PortPolicy {
                port,
                proto: "tcp".to_owned(),
                direction: "ingress".to_owned(),
                ..PortPolicy::default()
            },
            now().wall,
        )
        .key;
        maps.port_policy.remove(&key).unwrap();
    }
    for address in ["198.51.100.1", "198.51.100.2", "198.51.100.3"] {
        list(maps, List::Allow, address);
    }
    for address in ["0.0.0.0/0", "198.18.0.1", "198.18.0.2"] {
        list(maps, List::Block, address);
    }
    rule(maps, 8080, "allow");
    rule(maps, 81, "drop");
    rule(maps, 82, "drop");
    (dataplane, saved)
}

fn saved_addresses(maps: &mut FirewallMaps, list: List) -> Vec<String> {
    let entries = list_maps::entries(maps, list).unwrap();
    let mut found: Vec<String> = entries
        .iter()
        .map(|entry| entry.prefix.address().to_string())
        .collect();
    found.sort();
    found
}

#[test]
fn everything_saved_is_back_before_anything_added_leaves() {
    let (mut dataplane, saved) = changed();
    let watcher = Watcher::default();
    watcher.watch(&mut dataplane.maps);
    restore(&mut dataplane, saved).unwrap();
    let mut writes: Vec<String> = watcher
        .log()
        .into_iter()
        .filter(|write| !write.contains("config"))
        .collect();
    writes.dedup();
    assert_eq!(
        writes,
        [
            "insert allow4",
            "insert port_policy",
            "insert block4",
            "remove block4",
            "remove port_policy",
            "remove allow4",
        ]
    );
}

#[test]
fn one_failed_write_costs_no_entry() {
    let (mut dry, saved) = changed();
    let watcher = Watcher::default();
    watcher.watch(&mut dry.maps);
    restore(&mut dry, saved).unwrap();
    let log = watcher.log();
    let first = |write: &str| log.iter().position(|seen| seen == write).unwrap();

    let writes = [
        "insert allow4",
        "insert port_policy",
        "insert block4",
        "remove block4",
    ];
    for write in writes {
        let (mut dataplane, saved) = changed();
        let watcher = Watcher::default();
        watcher.watch(&mut dataplane.maps);
        watcher.fail_after(first(write));
        let restored = restore(&mut dataplane, saved);
        let maps = &mut dataplane.maps;
        let allowed = saved_addresses(maps, List::Allow);
        let blocked = saved_addresses(maps, List::Block);
        let ports = port_rules::rules(maps, now(), usize::MAX).unwrap();
        assert_eq!(allowed, ALLOWED, "{write}");
        assert_eq!(ports.len(), 3, "{write}");
        if let Some(removal) = write.strip_prefix("remove ") {
            let failures = restored.unwrap_err();
            assert_eq!(failures.len(), 1, "{failures:?}");
            assert!(failures[0].starts_with(&format!("rollback clear {removal}: ")));
            assert_eq!(blocked.len(), BLOCKED.len() + 1, "{blocked:?}");
        } else {
            restored.unwrap();
            assert_eq!(blocked, BLOCKED, "{write}");
        }
    }
}

#[test]
fn a_map_that_keeps_refusing_is_named_once_and_the_rest_is_restored() {
    let (mut dataplane, saved) = changed();
    let watcher = Watcher::default();
    watcher.watch(&mut dataplane.maps);
    watcher.refuse("insert allow4");
    let failures = restore(&mut dataplane, saved).unwrap_err();
    assert_eq!(failures.len(), 1, "{failures:?}");
    assert!(
        failures[0].starts_with("rollback restore allow4: "),
        "{failures:?}"
    );
    assert!(failures[0].ends_with(" (3 entries failed)"), "{failures:?}");
    assert_eq!(saved_addresses(&mut dataplane.maps, List::Block), BLOCKED);
}

#[test]
fn a_list_the_added_entries_filled_up_comes_back() {
    let mut dataplane = dataplane();
    dataplane.maps.block4 = Some(FakeMap::new(4).boxed());
    for address in BLOCKED {
        list(&mut dataplane.maps, List::Block, address);
    }
    let saved = capture(&mut dataplane).unwrap();
    for address in BLOCKED {
        list_maps::remove(&mut dataplane.maps, List::Block, prefix(address)).unwrap();
    }
    for address in ["198.18.0.1", "198.18.0.2", "198.18.0.3", "198.18.0.4"] {
        list(&mut dataplane.maps, List::Block, address);
    }
    restore(&mut dataplane, saved).unwrap();
    assert_eq!(saved_addresses(&mut dataplane.maps, List::Block), BLOCKED);
}

#[test]
fn the_status_of_the_previous_policy_comes_back() {
    let degraded = GeoDegraded {
        code: "GEO_RANGES_EXCEED_CAPACITY",
        state: crate::geo_apply::RANGES_CLEARED,
        message: "too many ranges".to_owned(),
    };
    let mut dataplane = dataplane();
    dataplane.geo_degraded = Some(degraded.clone());
    dataplane.scoped_skipped = 2;
    let saved = capture(&mut dataplane).unwrap();
    dataplane.geo_degraded = None;
    dataplane.scoped_skipped = 0;
    restore(&mut dataplane, saved).unwrap();
    assert_eq!(dataplane.geo_degraded, Some(degraded));
    assert_eq!(dataplane.scoped_skipped, 2);
}

#[test]
fn a_map_that_is_gone_is_reported() {
    let (mut dataplane, saved) = changed();
    dataplane.maps.block4 = None;
    let failures = restore(&mut dataplane, saved).unwrap_err();
    assert_eq!(failures, ["rollback map block4 unavailable"]);
}

#[test]
fn an_unchanged_host_restores_to_the_same_maps() {
    let (mut dataplane, _) = changed();
    let before = policy_dump(&dataplane.maps);
    let saved = capture(&mut dataplane).unwrap();
    restore(&mut dataplane, saved).unwrap();
    assert_eq!(policy_dump(&dataplane.maps), before);
}

#[test]
fn the_country_policy_comes_back_in_either_direction() {
    let switch = |maps: &mut FirewallMaps, record: &mut GeoRecord, mode, range: &str| {
        let ranges = IpPrefix::cover(range).unwrap();
        let codes = ["ID".parse().unwrap()];
        GeoMaps { maps, record }
            .apply_ranges(mode, &codes, &ranges)
            .unwrap();
    };
    for (from, to) in [
        (GeoMode::Block, GeoMode::Allow),
        (GeoMode::Allow, GeoMode::Block),
    ] {
        let mut host = dataplane();
        switch(&mut host.maps, &mut host.geo, from, "36.64.0.0/11");
        // Equal dumps also mean the start time of allow mode was not stamped again.
        let before = geo_dump(&host.maps);
        let saved = capture(&mut host).unwrap();
        switch(&mut host.maps, &mut host.geo, to, "1.80.0.0/13");
        restore(&mut host, saved).unwrap();
        assert_eq!(geo_dump(&host.maps), before);
        assert_eq!(host.geo.mode, from);
    }
}

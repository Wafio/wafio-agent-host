//! The order of a restore, and what it reports when it cannot write.

use wafio_host_model::{
    firewall::{GeoMode, PortPolicy},
    ip::IpPrefix,
};

use super::*;
use crate::{
    geo_apply::GeoDataplane,
    geo_maps::GeoMaps,
    list_maps::{self, List, NewEntry},
    port_rules,
    test_support::{Watcher, dataplane, geo_dump, now, policy_dump},
};

fn list(maps: &mut FirewallMaps, list: List, address: &str) {
    let entry = NewEntry {
        prefix: IpPrefix::cover(address).unwrap()[0],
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

/// The maps before a change, their snapshot, and the maps after it.
fn changed() -> (FirewallMaps, Saved) {
    let mut maps = dataplane().maps;
    list(&mut maps, List::Allow, "203.0.113.7");
    list(&mut maps, List::Block, "192.0.2.1");
    rule(&mut maps, 22, "allow");
    let saved = capture(&mut maps, &GeoRecord::default()).unwrap();
    list_maps::remove(
        &mut maps,
        List::Allow,
        IpPrefix::cover("203.0.113.7").unwrap()[0],
    )
    .unwrap();
    list(&mut maps, List::Allow, "198.51.100.1");
    list(&mut maps, List::Block, "0.0.0.0/0");
    rule(&mut maps, 80, "allow");
    rule(&mut maps, 81, "drop");
    (maps, saved)
}

#[test]
fn everything_saved_is_back_before_anything_added_leaves() {
    let (mut maps, saved) = changed();
    let watcher = Watcher::default();
    watcher.watch(&mut maps);
    restore(&mut maps, &mut GeoRecord::default(), saved).unwrap();
    let writes: Vec<String> = watcher
        .log()
        .into_iter()
        .filter(|write| !write.contains("config"))
        .collect();
    assert_eq!(
        writes,
        [
            "insert allow4",
            "insert port_policy",
            "insert block4",
            "remove block4",
            "remove port_policy",
            "remove port_policy",
            "remove allow4",
        ]
    );
}

#[test]
fn a_failed_write_is_reported_and_the_rest_is_restored() {
    let (mut maps, saved) = changed();
    let watcher = Watcher::default();
    watcher.watch(&mut maps);
    watcher.fail_after(0);
    let failures = restore(&mut maps, &mut GeoRecord::default(), saved).unwrap_err();
    assert_eq!(failures.len(), 1, "{failures:?}");
    assert!(
        failures[0].starts_with("rollback restore allow4: "),
        "{failures:?}"
    );
    let block = list_maps::entries(&mut maps, List::Block).unwrap();
    assert_eq!(block.len(), 1);
}

#[test]
fn a_map_that_is_gone_is_reported() {
    let (mut maps, saved) = changed();
    maps.block4 = None;
    let failures = restore(&mut maps, &mut GeoRecord::default(), saved).unwrap_err();
    assert_eq!(failures, ["rollback map block4 unavailable"]);
}

#[test]
fn an_unchanged_host_restores_to_the_same_maps() {
    let (mut maps, _) = changed();
    let before = policy_dump(&maps);
    let saved = capture(&mut maps, &GeoRecord::default()).unwrap();
    restore(&mut maps, &mut GeoRecord::default(), saved).unwrap();
    assert_eq!(policy_dump(&maps), before);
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
        let mut maps = dataplane().maps;
        let mut record = GeoRecord::default();
        switch(&mut maps, &mut record, from, "36.64.0.0/11");
        // Equal dumps also mean the start time of allow mode was not stamped again.
        let before = geo_dump(&maps);
        let saved = capture(&mut maps, &record).unwrap();
        switch(&mut maps, &mut record, to, "1.80.0.0/13");
        restore(&mut maps, &mut record, saved).unwrap();
        assert_eq!(geo_dump(&maps), before);
        assert_eq!(record.mode, from);
    }
}

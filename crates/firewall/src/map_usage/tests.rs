//! When a map counts as full.

use wafio_host_bpf::{
    HostMemory, PerCpu, SizedMap,
    abi::{ConnKey, ConnVal, IpKey, IpListVal},
    fake::{FakeMap, firewall_maps},
};

use super::*;
use crate::test_support::now;

fn sizes(names: &[&'static str]) -> MapSizes {
    MapSizes {
        scale: 0.5,
        source: ScaleSource::Auto,
        memory: HostMemory {
            bytes: 1 << 30,
            source: MemorySource::Meminfo,
        },
        possible_cpus: 1,
        maps: names
            .iter()
            .map(|&name| SizedMap {
                name,
                max_entries: 1,
                default_max_entries: 1000,
            })
            .collect(),
        warning: None,
    }
}

fn row<'a>(sizing: &'a MapSizing, name: &str) -> &'a MapCapacity {
    sizing.maps.iter().find(|row| row.name == name).unwrap()
}

#[test]
fn the_flow_table_is_full_when_the_live_flows_reach_its_free_margin() {
    let mut maps = firewall_maps();
    maps.conntrack = FakeMap::new(130).boxed();
    let flow = |proto| ConnKey {
        proto,
        ..ConnKey::default()
    };
    let fresh = ConnVal {
        last_seen_ns: now().ktime,
        ..ConnVal::default()
    };
    maps.conntrack.insert(&flow(6), &fresh).unwrap();
    maps.conntrack
        .insert(&flow(17), &ConnVal::default())
        .unwrap();
    let sizes = sizes(&["wafio_conntrack"]);
    let mut usage = Usage::default();
    usage.sample(&maps, &sizes, 0, now());
    let sizing = usage.sizing(&maps, &sizes).unwrap();
    assert_eq!(row(&sizing, "wafio_conntrack").entries, Some(1));
    assert_eq!(row(&sizing, "wafio_conntrack").last_full_at, None);

    maps.conntrack.insert(&flow(17), &fresh).unwrap();
    usage.sample(&maps, &sizes, 0, now());
    let sizing = usage.sizing(&maps, &sizes).unwrap();
    assert_eq!(
        row(&sizing, "wafio_conntrack").last_full_at,
        Some(now().wall)
    );
}

#[test]
fn refused_inserts_mark_the_state_tables_and_the_jail() {
    let mut maps = firewall_maps();
    let refused = maps.state_full.as_mut().unwrap();
    refused
        .insert(&STATE_FULL_SYN, &PerCpu(vec![3, 4]))
        .unwrap();
    let jailed = IpKey::default();
    maps.jail.insert(&jailed, &IpListVal::default()).unwrap();
    let sizes = sizes(&["wafio_syn_state", "wafio_jail", "wafio_geoip"]);
    let mut usage = Usage::default();
    usage.sample(&maps, &sizes, 2, now());
    let sizing = usage.sizing(&maps, &sizes).unwrap();
    assert_eq!(row(&sizing, "wafio_syn_state").full_count, Some(7));
    assert_eq!(
        row(&sizing, "wafio_syn_state").last_full_at,
        Some(now().wall)
    );
    assert_eq!(row(&sizing, "wafio_jail").full_count, Some(2));
    assert_eq!(row(&sizing, "wafio_jail").entries, Some(1));
    assert_eq!(row(&sizing, "wafio_geoip").last_full_at, None);
    assert_eq!((sizing.source, sizing.memory_source), ("auto", "meminfo"));
}

#[test]
fn sizes_are_shown_before_the_first_count_and_not_at_all_without_sizing() {
    let maps = firewall_maps();
    let usage = Usage::default();
    let sizing = usage.sizing(&maps, &sizes(&["wafio_jail"])).unwrap();
    assert_eq!(row(&sizing, "wafio_jail").max_entries, 65_536);
    assert_eq!(row(&sizing, "wafio_jail").entries, None);
    assert_eq!(sizing.sampled_at, None);
    assert!(usage.sizing(&maps, &sizes(&[])).is_none());
}

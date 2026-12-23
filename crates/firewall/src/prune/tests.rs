//! Which detection state is freed.

use std::net::IpAddr;

use wafio_host_bpf::{
    abi::{PortScanState, RateConfig, RateState},
    fake::{FakeMap, firewall_maps},
};

use super::*;

const SECOND: u64 = 1_000_000_000;
const NOW: u64 = 1000 * SECOND;

fn source(number: u32) -> IpKey {
    IpKey::from(IpAddr::from((0x0a00_0000 + number).to_be_bytes()))
}

fn started(seconds_ago: u64) -> RateState {
    RateState {
        window_start_ns: NOW - seconds_ago * SECOND,
        ..RateState::default()
    }
}

#[test]
fn sources_quiet_for_two_windows_are_removed() {
    let rates = FakeMap::new(8);
    let scans = FakeMap::new(8);
    let mut maps = firewall_maps();
    maps.rate_state = rates.boxed();
    maps.port_scan = scans.boxed();
    for (number, seconds_ago) in [(1, 2), (2, 3)] {
        maps.rate_state
            .insert(&source(number), &started(seconds_ago))
            .unwrap();
    }
    for (number, seconds_ago) in [(1, 20), (2, 21)] {
        let state = PortScanState {
            window_start_ns: NOW - seconds_ago * SECOND,
            ..PortScanState::default()
        };
        maps.port_scan.insert(&source(number), &state).unwrap();
    }
    prune(&mut maps, NOW, 0).unwrap();
    assert_eq!(rates.entries().len(), 1);
    assert_eq!(rates.entries()[0].0, source(1));
    assert_eq!(scans.entries().len(), 2, "one table a tick");
    for tick in 1..TABLES {
        prune(&mut maps, NOW, tick).unwrap();
    }
    assert_eq!(scans.entries().len(), 1);
    assert_eq!(scans.entries()[0].0, source(1));
}

#[test]
fn the_configured_window_counts_and_one_tick_removes_a_batch() {
    let count = BATCH as u32 + 1;
    let rates = FakeMap::new(count + 1);
    let mut maps = firewall_maps();
    maps.rate_state = rates.boxed();
    let config = RateConfig {
        window_ns: 10 * SECOND,
        ..RateConfig::default()
    };
    maps.rate_config.insert(&0, &config).unwrap();
    for number in 0..count {
        maps.rate_state
            .insert(&source(number), &started(60))
            .unwrap();
    }
    maps.rate_state
        .insert(&source(count), &started(15))
        .unwrap();
    prune(&mut maps, NOW, TABLES).unwrap();
    assert_eq!(rates.entries().len(), 2);
}

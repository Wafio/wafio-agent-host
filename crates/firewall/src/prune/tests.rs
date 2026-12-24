//! Which detection state is freed.

use std::net::IpAddr;

use wafio_host_bpf::{
    abi::{PortScanState, RateConfig, RateState, SynState},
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
fn one_tick_removes_the_sources_quiet_for_two_windows_from_every_table() {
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
    prune(&mut maps, &mut Cursors::default(), NOW).unwrap();
    assert_eq!(rates.entries().len(), 1);
    assert_eq!(rates.entries()[0].0, source(1));
    assert_eq!(scans.entries().len(), 1);
    assert_eq!(scans.entries()[0].0, source(1));
}

#[test]
fn the_configured_window_counts_and_one_tick_removes_a_batch_of_each_table() {
    let count = BATCH as u32 + 1;
    let rates = FakeMap::new(count + 1);
    let syns = FakeMap::new(count);
    let mut maps = firewall_maps();
    maps.rate_state = rates.boxed();
    maps.syn_state = syns.boxed();
    let config = RateConfig {
        window_ns: 10 * SECOND,
        ..RateConfig::default()
    };
    maps.rate_config.insert(&0, &config).unwrap();
    for number in 0..count {
        maps.rate_state
            .insert(&source(number), &started(60))
            .unwrap();
        let state = SynState {
            window_start_ns: NOW - 60 * SECOND,
            ..SynState::default()
        };
        maps.syn_state.insert(&source(number), &state).unwrap();
    }
    maps.rate_state
        .insert(&source(count), &started(15))
        .unwrap();
    prune(&mut maps, &mut Cursors::default(), NOW).unwrap();
    assert_eq!(rates.entries().len(), 2);
    assert_eq!(syns.entries().len(), 1);
}

#[test]
fn a_tick_looks_at_a_bounded_part_and_the_next_one_goes_on_behind_it() {
    let live = VISITS as u32 + 14_000;
    let total = live + 200;
    let rates = FakeMap::new(total);
    let mut maps = firewall_maps();
    maps.rate_state = rates.boxed();
    for number in 0..total {
        let age = if number < live { 0 } else { 60 };
        maps.rate_state
            .insert(&source(number), &started(age))
            .unwrap();
    }
    let mut cursors = Cursors::default();
    prune(&mut maps, &mut cursors, NOW).unwrap();
    assert_eq!(rates.entries().len() as u32, total);
    prune(&mut maps, &mut cursors, NOW).unwrap();
    assert_eq!(rates.entries().len() as u32, live);
    assert_eq!(cursors.rate, 0);
}

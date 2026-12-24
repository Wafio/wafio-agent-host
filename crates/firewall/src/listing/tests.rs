//! The rows the reports read from the maps.

use std::net::IpAddr;

use wafio_host_bpf::{
    abi::{BandwidthState, Be16, ConnKey, ConnVal, IpKey},
    fake::firewall_maps,
};
use wafio_host_model::{firewall::PortPolicy, ip::IpPrefix};

use super::*;
use crate::{list_maps::NewEntry, test_support::now};

const SECOND: u64 = 1_000_000_000;

fn key(last: u8, proto: u8) -> ConnKey {
    ConnKey {
        src: IpKey::from(IpAddr::from([192, 0, 2, last])),
        dst: IpKey::from(IpAddr::from([198, 51, 100, 1])),
        src_port: Be16::from(40000),
        dst_port: Be16::from(443),
        proto,
        ..ConnKey::default()
    }
}

fn seen(seconds_ago: u64, tcp_state: u32) -> ConnVal {
    ConnVal {
        first_seen_ns: now().ktime - seconds_ago * SECOND,
        last_seen_ns: now().ktime - seconds_ago * SECOND,
        packets: 3,
        bytes: 180,
        tcp_state,
        ..ConnVal::default()
    }
}

#[test]
fn only_open_flows_of_a_known_family_are_listed() {
    let mut maps = firewall_maps();
    let mut unparsed = key(9, PROTO_TCP);
    unparsed.src = IpKey::default();
    for (key, value) in [
        (key(1, PROTO_TCP), seen(299, abi::CONN_ESTABLISHED)),
        (key(2, PROTO_TCP), seen(300, abi::CONN_ESTABLISHED)),
        (key(3, PROTO_UDP), seen(29, 0)),
        (key(4, PROTO_UDP), seen(30, 0)),
        (unparsed, seen(0, 0)),
    ] {
        maps.conntrack.insert(&key, &value).unwrap();
    }
    let flows = connections(&maps, now(), 10).unwrap();
    let rows: Vec<String> = flows
        .iter()
        .map(|flow| format!("{} {} {}", flow.src_ip, flow.proto, flow.state))
        .collect();
    assert_eq!(rows, ["192.0.2.1 TCP established", "192.0.2.3 UDP new"]);
    assert_eq!((flows[0].src_port, flows[0].dst_port), (40000, 443));
    assert_eq!(connections(&maps, now(), 1).unwrap().len(), 1);
}

#[test]
fn bandwidth_rows_carry_the_counts_and_no_rates() {
    let mut maps = firewall_maps();
    let value = BandwidthState {
        ingress_bytes: 10,
        egress_bytes: 20,
        ..BandwidthState::default()
    };
    maps.bandwidth
        .insert(&IpKey::from(IpAddr::from([192, 0, 2, 1])), &value)
        .unwrap();
    let row = &bandwidth(&maps, 5).unwrap()[0];
    assert_eq!((row.ingress_bytes, row.egress_bytes), (10, 20));
    assert_eq!((row.ingress_bps, row.egress_bps), (0.0, 0.0));
}

fn block(maps: &mut FirewallMaps, address: &str, expires_ns: u64) {
    let entry = NewEntry {
        prefix: IpPrefix::cover(address).unwrap()[0],
        added_ns: now().ktime,
        expires_ns,
        ports: &[],
        hits: Some(2),
    };
    list_maps::put(maps, List::Block, &entry).unwrap();
}

#[test]
fn the_listing_keeps_lapsed_entries_and_the_lockout_check_does_not() {
    let mut maps = firewall_maps();
    block(&mut maps, "192.0.2.1", now().ktime - 1);
    block(&mut maps, "192.0.2.2", 0);
    assert_eq!(
        blocklist(&mut maps, List::Block, now(), 10).unwrap().len(),
        2
    );
    let live = live_blocks(&mut maps, List::Block, now()).unwrap();
    assert_eq!(live.len(), 1);
    assert_eq!((live[0].ip.as_str(), live[0].hit_count), ("192.0.2.2", 2));
    assert_eq!(live[0].expires_at, None);
}

#[test]
fn hits_are_sorted_and_a_list_that_cannot_be_read_is_left_out() {
    let mut maps = firewall_maps();
    block(&mut maps, "203.0.113.9", 0);
    block(&mut maps, "192.0.2.1", 0);
    for port in [443, 22] {
        let rule = PortPolicy {
            port,
            proto: "tcp".to_owned(),
            direction: "ingress".to_owned(),
            action: "allow".to_owned(),
            ..PortPolicy::default()
        };
        port_rules::put(&mut maps, &rule, now()).unwrap();
    }
    maps.allow4 = None;
    let hits = rule_hits(&mut maps, now());
    let blocked: Vec<&str> = hits
        .blocklist
        .iter()
        .map(|entry| entry.ip.as_str())
        .collect();
    assert_eq!(blocked, ["192.0.2.1", "203.0.113.9"]);
    assert!(hits.allowlist.is_empty());
    assert_eq!(hits.port_policies[0].port, 22);

    let snapshot = port_policies(&maps, now()).unwrap();
    assert_eq!(snapshot.count, 2);
    assert!(!snapshot.policies[0].added_at.is_empty());
    assert!(without_stamps(snapshot).policies[0].added_at.is_empty());
}

#[test]
fn either_flow_table_fills_at_most_half_of_the_rows_while_the_other_has_more() {
    let mut maps = firewall_maps();
    for last in 1..=6 {
        maps.conntrack
            .insert(&key(last, PROTO_TCP), &seen(1, abi::CONN_ESTABLISHED))
            .unwrap();
    }
    let inbound = maps.conntrack_in.as_mut().unwrap();
    for last in 1..=2 {
        inbound.insert(&key(last, PROTO_UDP), &seen(1, 0)).unwrap();
    }
    let rows = |limit| {
        let flows = connections(&maps, now(), limit).unwrap();
        let udp = flows.iter().filter(|flow| flow.proto == "UDP").count();
        (flows.len(), udp)
    };
    assert_eq!(rows(4), (4, 2));
    assert_eq!(rows(2), (2, 1));
    assert_eq!(rows(7), (7, 2));
    assert_eq!(rows(10), (8, 2));
}

//! Perf records, the send queue and the counters.

use wafio_host_bpf::abi::{Be16, IpKey};

use super::*;
use crate::test_support::now;

fn record() -> PerfEventData {
    PerfEventData {
        timestamp_ns: now().ktime,
        src_ip: IpKey::from(IpAddr::from([203, 0, 113, 7])),
        src_port: Be16::from(40000),
        dst_port: Be16::from(22),
        proto: 6,
        action: 1,
        reason: abi::REASON_GEOBLOCK,
        tcp_flags: 0x12,
        pkt_len: 60,
        rule_id: abi::GEO_EVENT_ALLOW_MODE,
        ..PerfEventData::default()
    }
}

/// The bytes of a record as the kernel sends them.
fn bytes(record: &PerfEventData) -> Vec<u8> {
    let key = |key: &IpKey| [&[key.family][..], &key.pad, &key.addr].concat();
    [
        &record.timestamp_ns.to_ne_bytes()[..],
        &key(&record.src_ip),
        &key(&record.dst_ip),
        &record.src_port.get().to_be_bytes(),
        &record.dst_port.get().to_be_bytes(),
        &[record.proto, record.action, record.reason, record.tcp_flags],
        &record.pkt_len.to_ne_bytes(),
        &record.rule_id.to_ne_bytes(),
    ]
    .concat()
}

#[test]
fn a_record_becomes_an_event() {
    let store = EventStore::new();
    store.record(&bytes(&record()), now());
    let mut events = Vec::new();
    store.drain(0, &mut events);
    let event = &events[0];
    assert_eq!(event.timestamp, now().wall);
    assert_eq!(event.src_ip.to_string(), "203.0.113.7");
    assert_eq!(event.dst_ip.to_string(), "::");
    assert_eq!((event.src_port, event.dst_port), (40000, 22));
    assert_eq!(
        (&*event.proto, &*event.action, &*event.reason),
        ("TCP", "drop", "geoblock")
    );
    assert_eq!(&*event.tcp_flags, "SYN|ACK");
    assert_eq!(
        (event.pkt_len, event.rule_id, event.geo_mode),
        (60, 2, "allow")
    );
}

#[test]
fn flags_are_of_tcp_and_the_geo_mode_of_a_country_drop() {
    let udp = PerfEventData {
        proto: 17,
        reason: abi::REASON_PORT_POLICY,
        action: 99,
        ..record()
    };
    let event = decode(&udp, now());
    assert_eq!(
        (&*event.proto, &*event.action, &*event.reason),
        ("UDP", "unknown_99", "port_policy")
    );
    assert_eq!((&*event.tcp_flags, event.geo_mode), ("", ""));
    assert_eq!(&*protocol_name(2), "proto_2");
}

#[test]
fn a_short_record_is_counted() {
    let store = EventStore::new();
    store.record(&bytes(&record())[..63], now());
    assert_eq!(store.counters().decode_failures, 1);
    assert_eq!(store.pending(), 0);
}

fn numbered(number: u32) -> FirewallEvent {
    decode(
        &PerfEventData {
            pkt_len: number,
            ..record()
        },
        now(),
    )
}

fn drain(store: &EventStore, limit: usize) -> Vec<u32> {
    let mut events = Vec::new();
    store.drain(limit, &mut events);
    events.iter().map(|event| event.pkt_len).collect()
}

#[test]
fn each_event_is_drained_once_oldest_first_in_batches() {
    let store = EventStore::new();
    (1..=10).for_each(|number| store.push(numbered(number)));
    assert_eq!(drain(&store, 4), [1, 2, 3, 4]);
    assert_eq!(drain(&store, 4), [5, 6, 7, 8]);
    assert_eq!(drain(&store, 4), [9, 10]);
    assert!(drain(&store, 4).is_empty());
    store.push(numbered(11));
    assert_eq!(drain(&store, 0), [11]);
    store.push(numbered(12));
    assert_eq!(store.recent(None, 1000).records.len(), 12);
    assert_eq!(store.pending(), 1);
}

#[test]
fn a_full_queue_drops_the_oldest_and_says_how_many() {
    let store = EventStore::new();
    let pushed = QUEUE_CAPACITY as u32 + 3;
    (1..=pushed).for_each(|number| store.push(numbered(number)));
    assert_eq!(store.pending(), QUEUE_CAPACITY);
    assert_eq!(drain(&store, 0).first(), Some(&4));
    assert_eq!(store.counters().dropped, 3);
}

#[test]
fn lost_samples_add_up() {
    let store = EventStore::new();
    store.lost(3);
    store.lost(4);
    assert_eq!(store.counters().lost, 7);
}

//! The jail when it is full, and its listing.

use wafio_host_bpf::fake::{FakeMap, firewall_maps};

use super::*;
use crate::test_support::now;

const HOUR: Duration = Duration::from_secs(3600);

fn jail(capacity: u32) -> (FirewallMaps, JailState) {
    let mut maps = firewall_maps();
    maps.jail = FakeMap::new(capacity).boxed();
    (maps, JailState::default())
}

fn listed(maps: &FirewallMaps, at: Now, limit: usize) -> (Vec<String>, usize) {
    let (entries, total) = listing(maps, at, limit).unwrap();
    (entries.into_iter().map(|entry| entry.ip).collect(), total)
}

fn later(seconds: u64) -> Now {
    let base = now();
    Now {
        wall: base.wall.checked_add(Duration::from_secs(seconds)).unwrap(),
        ktime: base.ktime + seconds * 1_000_000_000,
    }
}

#[test]
fn only_single_addresses_are_jailed() {
    let (mut maps, mut state) = jail(4);
    let refused = add(&mut maps, &mut state, "10.0.0.0/8", HOUR, now()).unwrap_err();
    assert_eq!(
        refused,
        "invalid IP list entry: the jail takes single addresses, not \"10.0.0.0/8\""
    );
    add(&mut maps, &mut state, "::ffff:192.0.2.1", HOUR, now()).unwrap();
    assert_eq!(listed(&maps, now(), 10), (vec!["192.0.2.1".to_owned()], 1));
}

#[test]
fn a_full_jail_frees_the_lapsed_entries_and_else_counts_the_refusal() {
    let (mut maps, mut state) = jail(2);
    add(
        &mut maps,
        &mut state,
        "192.0.2.1",
        Duration::from_secs(10),
        now(),
    )
    .unwrap();
    add(&mut maps, &mut state, "192.0.2.2", HOUR, now()).unwrap();
    add(&mut maps, &mut state, "192.0.2.3", HOUR, later(60)).unwrap();
    assert_eq!(state.refused, 0);
    assert_eq!(listed(&maps, later(60), 10).1, 2);

    let refused = add(&mut maps, &mut state, "192.0.2.4", HOUR, later(60)).unwrap_err();
    assert_eq!(
        refused,
        "IP list exceeds map capacity: the jail is full: 192.0.2.4 not jailed"
    );
    assert_eq!(state.refused, 1);
    add(&mut maps, &mut state, "192.0.2.2", HOUR, later(60)).unwrap();
}

#[test]
fn a_full_jail_is_swept_at_most_once_a_second() {
    let (mut maps, mut state) = jail(1);
    add(&mut maps, &mut state, "192.0.2.1", HOUR, now()).unwrap();
    add(&mut maps, &mut state, "192.0.2.2", HOUR, now()).unwrap_err();
    // Lapsed now, but the sweep of a moment ago is not repeated.
    add(&mut maps, &mut state, "192.0.2.2", HOUR, later(7200)).unwrap_err();
    state.swept_at = None;
    add(&mut maps, &mut state, "192.0.2.2", HOUR, later(7200)).unwrap();
}

#[test]
fn the_listing_has_permanent_entries_first_and_then_the_latest_expiry() {
    let (mut maps, mut state) = jail(8);
    for (address, seconds) in [("192.0.2.1", 100), ("192.0.2.2", 300), ("192.0.2.3", 5)] {
        add(
            &mut maps,
            &mut state,
            address,
            Duration::from_secs(seconds),
            now(),
        )
        .unwrap();
    }
    let permanent = IpKey::from(IpAddr::from([192, 0, 2, 9]));
    maps.jail.insert(&permanent, &IpListVal::default()).unwrap();
    let (first, total) = listed(&maps, later(10), 2);
    assert_eq!(first, ["192.0.2.9", "192.0.2.2"]);
    assert_eq!(total, 3);
}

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

fn address(number: u32) -> String {
    IpAddr::from((0x0a00_0000 + number).to_be_bytes()).to_string()
}

#[test]
fn a_push_never_shortens_a_jail_and_never_takes_an_entry_over() {
    let (mut maps, mut state) = jail(8);
    let held = |maps: &FirewallMaps, text: &str| {
        let key = IpKey::from(text.parse::<IpAddr>().unwrap());
        maps.jail.get(&key).unwrap().unwrap()
    };
    let first = "192.0.2.1";
    push(&mut maps, &mut state, first, HOUR, now()).unwrap();
    let long = held(&maps, first);
    push(
        &mut maps,
        &mut state,
        first,
        Duration::from_millis(1),
        now(),
    )
    .unwrap();
    let kept = held(&maps, first);
    assert_eq!(
        (kept.expires_ns, kept.rule_type),
        (long.expires_ns, RULE_JAIL_PUSH)
    );
    push(&mut maps, &mut state, first, 2 * HOUR, now()).unwrap();
    assert!(held(&maps, first).expires_ns > long.expires_ns);
    add(&mut maps, &mut state, first, Duration::from_secs(60), now()).unwrap();
    let replaced = held(&maps, first);
    assert!(replaced.expires_ns < long.expires_ns);
    assert_eq!(replaced.rule_type, RULE_BLOCKLIST);
    push(&mut maps, &mut state, first, 2 * HOUR, now()).unwrap();
    assert_eq!(held(&maps, first).rule_type, RULE_BLOCKLIST);

    add(
        &mut maps,
        &mut state,
        "192.0.2.3",
        Duration::from_millis(1),
        now(),
    )
    .unwrap();
    push(&mut maps, &mut state, "192.0.2.3", HOUR, later(5)).unwrap();
    assert_eq!(held(&maps, "192.0.2.3").rule_type, RULE_JAIL_PUSH);
}

#[test]
fn a_full_jail_gives_a_push_the_place_of_the_oldest_pushes() {
    const CAPACITY: u32 = 256;
    const BATCH: u32 = CAPACITY / 64;
    const KEPT: u32 = 10;
    let (mut maps, mut state) = jail(CAPACITY);
    for number in 0..KEPT {
        add(&mut maps, &mut state, &address(number), HOUR, now()).unwrap();
    }
    for number in KEPT..CAPACITY {
        // The oldest go first, whatever their time.
        let ttl = 100 * 365 * 24 * HOUR;
        push(
            &mut maps,
            &mut state,
            &address(number),
            ttl,
            later(u64::from(number)),
        )
        .unwrap();
    }
    let at = later(u64::from(CAPACITY));
    add(&mut maps, &mut state, &address(CAPACITY), HOUR, at).unwrap_err();
    push(&mut maps, &mut state, &address(CAPACITY), HOUR, at).unwrap();
    assert_eq!(listed(&maps, at, 1000).1 as u32, CAPACITY - BATCH + 1);
    let held = |maps: &FirewallMaps, number: u32| {
        let key = IpKey::from(address(number).parse::<IpAddr>().unwrap());
        maps.jail.get(&key).unwrap().is_some()
    };
    assert!((0..KEPT).all(|number| held(&maps, number)));
    assert!(!held(&maps, KEPT) && !held(&maps, KEPT + BATCH - 1));
    assert!(held(&maps, KEPT + BATCH) && held(&maps, CAPACITY - 1));

    // More than one within the second, and the earlier ones of these stay.
    for number in 1..=3 * BATCH {
        push(&mut maps, &mut state, &address(CAPACITY + number), HOUR, at).unwrap();
    }
    assert!((0..=3 * BATCH).all(|number| held(&maps, CAPACITY + number)));
    assert_eq!(state.refused, 1);
}

#[test]
fn a_push_with_nothing_to_evict_does_not_sweep_again_within_the_second() {
    let (mut maps, mut state) = jail(2);
    add(&mut maps, &mut state, &address(0), HOUR, now()).unwrap();
    add(&mut maps, &mut state, &address(1), HOUR, now()).unwrap();
    push(&mut maps, &mut state, &address(2), HOUR, now()).unwrap_err();
    // A slot that a sweep would free stays taken.
    push(&mut maps, &mut state, &address(3), HOUR, later(7200)).unwrap_err();
    assert_eq!(state.refused, 2);
}

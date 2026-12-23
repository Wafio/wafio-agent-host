//! The country ranges and lookups, against a small database.

use wafio_host_bpf::fake::{FakeMap, firewall_maps};

use super::*;

// The other writers of the helper serve the tests of the geo crate.
#[allow(dead_code)]
#[path = "../../../geo/tests/mmdb/mod.rs"]
mod mmdb;

pub(crate) fn database() -> (tempfile::TempDir, CountryDb) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("country.mmdb");
    mmdb::Mmdb::new("DBIP-Country-Lite", 6)
        .country("1.2.0.0/16", "ID")
        .country("5.6.7.0/24", "SG")
        .country("2001:db8::/32", "ID")
        .alias_of_ipv4("::ffff:0:0/96")
        .write(&path);
    let database = CountryDb::open(&path).unwrap();
    (directory, database)
}

fn address(text: &str) -> IpAddr {
    text.parse().unwrap()
}

#[test]
fn the_ranges_of_the_chosen_countries() {
    let (_directory, database) = database();
    let mut ranges: Vec<String> = resolve(&database, &["ID".parse().unwrap()])
        .unwrap()
        .iter()
        .map(ToString::to_string)
        .collect();
    ranges.sort();
    assert_eq!(ranges, ["1.2.0.0/16", "2001:db8::/32"]);
}

#[test]
fn private_and_special_addresses_are_not_looked_up() {
    for text in [
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "127.0.0.1",
        "169.254.0.1",
        "100.64.0.1",
        "224.0.0.1",
        "0.0.0.0",
        "::1",
        "::",
        "fe80::1",
        "ff02::1",
        "::ffff:10.0.0.1",
    ] {
        assert!(!is_public(address(text)), "{text}");
    }
    for text in ["1.2.3.4", "100.128.0.1", "2001:db8::1"] {
        assert!(is_public(address(text)), "{text}");
    }
}

#[test]
fn the_seen_set_starts_over_at_the_size_of_the_map() {
    let mut looked = Looked::default();
    let numbered = |last: u8| IpAddr::from([192, 0, 2, last]);
    for last in 1..=3 {
        assert!(looked.reserve(numbered(last), 3));
    }
    assert!(!looked.reserve(numbered(2), 3));
    assert_eq!(looked.0.len(), 3);
    assert!(looked.reserve(numbered(4), 3));
    assert_eq!(looked.0.len(), 1);
    assert!(looked.reserve(numbered(1), 3));
    looked.forget(numbered(1));
    assert!(looked.reserve(numbered(1), 3));
    for last in 5..=9 {
        assert!(looked.reserve(numbered(last), 0));
    }
}

#[test]
fn each_new_public_source_is_loaded_once() {
    let (_directory, database) = database();
    let geoip = FakeMap::new(16);
    let mut maps = firewall_maps();
    maps.geoip = geoip.boxed();
    let mut looked = Looked::default();
    let sources = ["1.2.3.4", "1.2.3.4", "10.0.0.1", "9.9.9.9", "5.6.7.8"].map(address);
    assert_eq!(
        enrich(&mut maps, &mut looked, &database, sources.into_iter()),
        2
    );
    assert_eq!(
        enrich(&mut maps, &mut looked, &database, sources.into_iter()),
        0
    );
    let value = geoip.entries()[0].1;
    assert_eq!(value.country_code, country_key("ID".parse().unwrap()));
    assert_eq!(value.action, 1);
}

#[test]
fn a_source_the_map_refused_is_tried_again() {
    let (_directory, database) = database();
    let geoip = FakeMap::new(16);
    let mut maps = firewall_maps();
    maps.geoip = geoip.boxed();
    let mut looked = Looked::default();
    geoip.fail_after(0);
    let sources = [address("1.2.3.4")];
    assert_eq!(
        enrich(&mut maps, &mut looked, &database, sources.into_iter()),
        0
    );
    geoip.heal();
    assert_eq!(
        enrich(&mut maps, &mut looked, &database, sources.into_iter()),
        1
    );
}

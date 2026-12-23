//! The country ranges: the golden cases, and what a packet meets between any two writes.

use std::net::IpAddr;

use serde::Deserialize;
use serde_json::{Value, json};
use wafio_host_bpf::fake::{FakeMap, firewall_maps};
use wafio_host_golden::{Case, load};

use super::*;
use crate::test_support::Watcher;

const CAPACITY: usize = 262_144;

fn prefix(text: &str) -> IpPrefix {
    IpPrefix::cover(text).unwrap()[0]
}

fn prefixes(texts: &[&str]) -> Vec<IpPrefix> {
    texts.iter().map(|text| prefix(text)).collect()
}

fn spelled(prefix: &IpPrefix) -> String {
    format!("{}/{}", prefix.address(), prefix.length())
}

#[derive(Deserialize)]
struct Held {
    prefix: String,
    value: u8,
}

#[derive(Deserialize)]
struct Record {
    mode: String,
    allow_since_ns: u64,
}

#[derive(Deserialize)]
struct Swap {
    ranges: Vec<Held>,
    mode_record: Option<Record>,
    mode: String,
    prefixes: Vec<String>,
}

fn mode(text: &str) -> GeoMode {
    GeoMode::parse(text).unwrap()
}

fn record(record: &Record) -> abi::GeoConfig {
    abi::GeoConfig {
        mode: match mode(&record.mode) {
            GeoMode::Allow => abi::GEO_MODE_ALLOW,
            GeoMode::Block => abi::GEO_MODE_BLOCK,
        },
        allow_since_ns: record.allow_since_ns,
        ..abi::GeoConfig::default()
    }
}

fn written(write: &GeoWrite) -> Value {
    match write {
        GeoWrite::Mode(config) => {
            let mode = if config.mode == abi::GEO_MODE_ALLOW {
                "allow"
            } else {
                "block"
            };
            let record = json!({ "mode": mode, "allow_since_ns": config.allow_since_ns });
            json!({ "op": "mode", "mode_record": record })
        }
        GeoWrite::Put(range, value) => {
            json!({ "op": "put", "prefix": spelled(range), "value": value })
        }
        GeoWrite::Remove(range) => json!({ "op": "del", "prefix": spelled(range) }),
    }
}

#[test]
fn golden_writes() {
    for case in load::<Vec<Case<Swap>>>("geo_writes") {
        let input = &case.input;
        let existing = input
            .ranges
            .iter()
            .map(|held| (prefix(&held.prefix), held.value))
            .collect();
        let wanted = input.prefixes.iter().map(|text| prefix(text)).collect();
        let current = input.mode_record.as_ref().map(record);
        let planned = plan_ranges(
            &existing,
            current,
            mode(&input.mode),
            wanted,
            1000,
            CAPACITY,
        );
        let actual = match planned {
            Ok(replacement) => json!({
                "writes": replacement.writes.iter().map(written).collect::<Vec<_>>(),
                "v4": replacement.v4,
                "v6": replacement.v6,
            }),
            Err(failure) => json!({ "error": failure.message }),
        };
        case.check(&actual);
    }
}

#[test]
fn golden_merges() {
    for case in load::<Vec<Case<Vec<String>>>>("geo_merge") {
        let ranges = case.input.iter().map(|text| prefix(text)).collect();
        let (v4, v6) = geo_ranges_fit(ranges).unwrap();
        case.check(&json!({
            "v4": v4.iter().map(spelled).collect::<Vec<_>>(),
            "v6": v6.iter().map(spelled).collect::<Vec<_>>(),
        }));
    }
}

/// What the XDP country step does with a source.
fn dropped(maps: &mut FirewallMaps, source: &str) -> bool {
    let address: IpAddr = source.parse().unwrap();
    let value = read_ranges(maps)
        .unwrap()
        .into_iter()
        .filter(|(range, _)| range.contains(&prefix(&address.to_string())))
        .max_by_key(|(range, _)| range.length())
        .map(|(_, value)| value);
    match live_mode(maps) {
        GeoMode::Allow => value != Some(abi::GEO_CIDR_ALLOWED),
        GeoMode::Block => value == Some(abi::GEO_CIDR_BLOCKED),
    }
}

fn replacement(maps: &mut FirewallMaps, mode: GeoMode, ranges: &[&str]) -> Replacement {
    let existing = read_ranges(maps).unwrap();
    let current = read_record(maps).unwrap();
    plan_ranges(&existing, current, mode, prefixes(ranges), 1000, CAPACITY).unwrap()
}

fn replace(maps: &mut FirewallMaps, mode: GeoMode, ranges: &[&str]) {
    let replacement = replacement(maps, mode, ranges);
    execute(maps, &replacement.writes).unwrap();
}

#[test]
fn a_switch_never_drops_what_both_policies_pass_nor_passes_what_both_drop() {
    use GeoMode::{Allow, Block};
    let id: &[&str] = &["36.64.0.0/11", "2001:df0::/32"];
    let cn: &[&str] = &["1.80.0.0/13", "2400:da00::/32"];
    let id_sg: &[&str] = &["36.64.0.0/11", "2001:df0::/32", "8.128.0.0/10"];
    let cn_sg: &[&str] = &["1.80.0.0/13", "2400:da00::/32", "8.128.0.0/10"];
    let id_addresses: &[&str] = &["36.70.1.1", "2001:df0::1"];
    let cn_addresses: &[&str] = &["1.80.1.1", "2400:da00::1"];
    let none: &[&str] = &[];
    // From, to, the sources both pass, the sources both drop.
    for (from, to, passed, refused) in [
        ((Block, cn), (Allow, id), id_addresses, cn_addresses),
        ((Allow, id), (Allow, id_sg), id_addresses, cn_addresses),
        ((Allow, id_sg), (Allow, id), id_addresses, cn_addresses),
        ((Allow, id), (Block, cn), id_addresses, none),
        ((Block, cn), (Block, cn_sg), id_addresses, cn_addresses),
        ((Allow, id), (Block, none), id_addresses, none),
    ] {
        let mut maps = firewall_maps();
        replace(&mut maps, from.0, from.1);
        for write in replacement(&mut maps, to.0, to.1).writes {
            execute(&mut maps, &[write]).unwrap();
            for source in passed {
                assert!(
                    !dropped(&mut maps, source),
                    "{source} dropped after {write:?}"
                );
            }
            for source in refused {
                assert!(
                    dropped(&mut maps, source),
                    "{source} passed after {write:?}"
                );
            }
        }
    }
}

#[test]
fn a_failed_switch_to_allow_stays_in_block_mode() {
    let mut maps = firewall_maps();
    replace(&mut maps, GeoMode::Block, &["1.80.0.0/13"]);
    let writes = replacement(&mut maps, GeoMode::Allow, &["36.64.0.0/11", "8.128.0.0/10"]).writes;
    let watcher = Watcher::default();
    watcher.watch(&mut maps);
    watcher.fail_after(1);
    let (range, _) = execute(&mut maps, &writes).unwrap_err();
    assert_eq!(range, Some(prefix("36.64.0.0/11")));
    assert_eq!(live_mode(&maps), GeoMode::Block);
    assert!(dropped(&mut maps, "1.80.1.1"));
}

#[test]
fn allow_mode_needs_the_mode_record_and_block_mode_does_not() {
    let mut maps = firewall_maps();
    maps.geo_config = None;
    let refused = plan_ranges(
        &Ranges::new(),
        read_record(&maps).unwrap(),
        GeoMode::Allow,
        prefixes(&["36.64.0.0/11"]),
        1000,
        CAPACITY,
    );
    assert_eq!(refused.unwrap_err().code, "GEO_ALLOW_UNSUPPORTED");
    replace(&mut maps, GeoMode::Block, &["1.80.0.0/13"]);
    assert_eq!(read_ranges(&mut maps).unwrap().len(), 1);
}

#[test]
fn ranges_past_the_capacity_are_refused() {
    // Every other address, so that nothing merges.
    let many = (0..=CAPACITY as u32)
        .map(|at| IpPrefix::new(IpAddr::from((0x0a00_0000 + at * 2).to_be_bytes()), 32).unwrap())
        .collect();
    let refused = plan_ranges(&Ranges::new(), None, GeoMode::Block, many, 0, CAPACITY);
    assert_eq!(refused.unwrap_err().code, "GEO_RANGES_EXCEED_CAPACITY");
}

#[test]
fn old_ranges_leave_first_only_when_both_sets_do_not_fit() {
    let ranges =
        |texts: &[&str]| -> Ranges { texts.iter().map(|text| (prefix(text), 1)).collect() };
    let old = ranges(&["10.0.0.0/24", "10.0.2.0/24"]);
    let new = ranges(&["10.0.4.0/24", "10.0.6.0/24"]);
    let ops = |record: abi::GeoConfig, capacity| -> String {
        plan_sync(&old, &new, record, true, capacity)
            .iter()
            .map(|write| match write {
                GeoWrite::Mode(_) => 'm',
                GeoWrite::Put(..) => 'p',
                GeoWrite::Remove(_) => 'r',
            })
            .collect()
    };
    let block = abi::GeoConfig::default();
    let allow = abi::GeoConfig {
        mode: abi::GEO_MODE_ALLOW,
        ..block
    };
    assert_eq!(ops(block, 4), "mpprr");
    assert_eq!(ops(allow, 4), "ppmrr");
    assert_eq!(ops(block, 2), "mrrpp");
    assert_eq!(ops(allow, 2), "rrppm");
}

#[test]
fn local_subnets_are_added_before_the_old_ones_leave() {
    let local4 = FakeMap::new(4);
    let mut maps = firewall_maps();
    maps.geo_local4 = Some(local4.boxed());
    set_local_subnets(&mut maps, &prefixes(&["192.168.1.0/24"])).unwrap();
    let watcher = Watcher::default();
    watcher.watch(&mut maps);
    set_local_subnets(&mut maps, &prefixes(&["10.1.0.0/16"])).unwrap();
    assert_eq!(watcher.log(), ["insert geo_local4", "remove geo_local4"]);
    assert_eq!(local4.entries()[0].0.addr, [10, 1, 0, 0]);
}

#[test]
fn local_subnets_past_the_table_are_refused_and_old_objects_have_none() {
    let mut maps = firewall_maps();
    let many: Vec<IpPrefix> = (0..1025u32)
        .map(|at| IpPrefix::new(IpAddr::from((0x0a00_0000 + (at << 8)).to_be_bytes()), 24).unwrap())
        .collect();
    let refused = set_local_subnets(&mut maps, &many).unwrap_err();
    assert_eq!(
        refused,
        "1025 interface subnets exceed the 1024 the geo local table holds"
    );
    maps.geo_local4 = None;
    set_local_subnets(&mut maps, &many).unwrap();
}

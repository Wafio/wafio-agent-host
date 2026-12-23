use serde::Deserialize;
use serde_json::{Value, json};
use wafio_host_golden::{assert_matches, load};

use super::{
    capacity::{SUBNETS_V4, SUBNETS_V6},
    nesting::{WALK_MAX, merge},
    scopes::MAX_SCOPES,
    *,
};
use crate::{
    firewall::{GuardCode, GuardFinding},
    ip::tests::spread,
};

fn now() -> Timestamp {
    "2026-01-02T03:04:05Z".parse().unwrap()
}

fn later() -> Option<Timestamp> {
    "2026-01-02T04:04:05Z".parse().ok()
}

fn refusal(finding: &GuardFinding) -> Value {
    json!({"code": finding.code, "error": finding.detail})
}

#[derive(Deserialize)]
struct Scopes {
    name: String,
    scopes: Option<Vec<PortScope>>,
    expected: Value,
}

#[test]
fn golden_port_scopes() {
    for case in load::<Vec<Scopes>>("port_scopes") {
        let mut actual = match normalize_scopes(&case.scopes.unwrap_or_default()) {
            Ok(scopes) => json!({"scopes": scopes}),
            Err(finding) => refusal(&finding),
        };
        // The golden files also spell the scopes as the dashboard badges do.
        let spelled: Vec<String> = actual["scopes"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|scope| match (&scope["from"], &scope["to"]) {
                (from, to) if from == to => format!("{from}/{}", scope["proto"].as_str().unwrap()),
                (from, to) => format!("{from}-{to}/{}", scope["proto"].as_str().unwrap()),
            })
            .collect();
        actual["key"] = spelled.join(",").into();
        if actual["scopes"].as_array().is_some_and(Vec::is_empty) {
            actual.as_object_mut().unwrap().remove("scopes");
        }
        assert_matches(&case.name, &case.expected, &actual);
    }
}

#[derive(Deserialize)]
struct Table {
    name: String,
    expected: Value,
}

#[test]
fn golden_list_capacities() {
    let tables = load::<Vec<Table>>("tables");
    let golden = &tables
        .iter()
        .find(|t| t.name == "capacities")
        .unwrap()
        .expected;
    for (name, held) in [
        ("allow_scopes", MAX_SCOPES),
        ("list_walk", WALK_MAX),
        ("allowlist", ALLOWLIST_CAPACITY),
        ("blocklist", BLOCKLIST_CAPACITY),
        ("egress_blocklist", EGRESS_BLOCKLIST_CAPACITY),
        ("egress_subnet_v4", SUBNETS_V4),
        ("egress_subnet_v6", SUBNETS_V6),
    ] {
        assert_eq!(golden[name], held, "{name}");
    }
}

#[derive(Deserialize)]
struct Count {
    name: String,
    entries: Vec<String>,
    capacity: usize,
    expected: Value,
}

#[test]
fn golden_list_counts() {
    for case in load::<Vec<Count>>("list_count") {
        let entries = case.entries.iter().map(String::as_str);
        let actual = match count_list_prefixes(entries, case.capacity) {
            Ok(count) => json!({"count": count}),
            Err(finding) => {
                let mut actual = refusal(&finding);
                actual["count"] = 0.into();
                actual
            }
        };
        assert_matches(&case.name, &case.expected, &actual);
    }
}

#[derive(Deserialize)]
struct Capacity {
    name: String,
    blocks: Vec<Blocks>,
    expected: Value,
}

#[derive(Deserialize)]
struct Blocks {
    first: String,
    count: u32,
    stride: u32,
}

fn block(ip: &str, expires_at: Option<Timestamp>) -> BlocklistEntry {
    BlocklistEntry {
        ip: ip.into(),
        expires_at,
        ..BlocklistEntry::default()
    }
}

#[test]
fn golden_egress_capacity() {
    for case in load::<Vec<Capacity>>("egress_capacity") {
        let entries: Vec<BlocklistEntry> = case
            .blocks
            .iter()
            .flat_map(|blocks| spread(&blocks.first, blocks.count, blocks.stride))
            .map(|prefix| block(&prefix.to_string(), None))
            .collect();
        let actual = match check_egress_capacity(&entries) {
            Ok(()) => json!({}),
            Err(finding) => refusal(&finding),
        };
        assert_matches(&case.name, &case.expected, &actual);
    }
}

#[test]
fn an_egress_entry_that_does_not_parse_is_refused() {
    let finding = check_egress_capacity(&[block("nonsense", None)]).unwrap_err();
    assert_eq!(finding.code, GuardCode::InvalidIp);
    // Single addresses and the family-wide entries share a map, so they are not counted as prefixes.
    let mixed = ["2001:db8::/64", "192.0.2.0/24", "198.51.100.7", "::/0"].map(|ip| block(ip, None));
    assert_eq!(check_egress_capacity(&mixed), Ok(()));
}

#[test]
fn a_family_wide_entry_takes_no_place_in_the_tries() {
    let mut entries: Vec<BlocklistEntry> = spread("10.0.0.0/24", SUBNETS_V4 as u32, 1)
        .iter()
        .map(|prefix| block(&prefix.to_string(), None))
        .collect();
    entries.push(block("0.0.0.0/0", None));
    assert_eq!(check_egress_capacity(&entries), Ok(()));
}

#[derive(Deserialize)]
struct Deadlines {
    name: String,
    now: Timestamp,
    entries: Vec<Deadline>,
    expected: Value,
}

#[derive(Deserialize)]
struct Deadline {
    ip: String,
    expires_at: Option<Timestamp>,
    #[serde(default)]
    scoped: bool,
}

#[test]
fn golden_list_deadlines() {
    for case in load::<Vec<Deadlines>>("list_deadlines") {
        let entries = case
            .entries
            .iter()
            .map(|e| (e.ip.as_str(), e.expires_at, e.scoped));
        let actual: Vec<Value> = merge(entries, case.now)
            .unwrap()
            .into_iter()
            .map(|(prefix, listed)| {
                let mut merged = json!({"key": prefix.to_string()});
                if let Some(deadline) = listed.deadline {
                    merged["expires_at"] = json!(deadline);
                }
                if listed.scoped {
                    merged["scoped"] = true.into();
                }
                merged
            })
            .collect();
        assert_matches(&case.name, &case.expected, &actual);
    }
}

/// `~` marks an entry that expires.
fn blocks(entries: &[&str]) -> Vec<BlocklistEntry> {
    entries
        .iter()
        .map(|entry| match entry.strip_suffix('~') {
            Some(ip) => block(ip, later()),
            None => block(entry, None),
        })
        .collect()
}

#[test]
fn the_dataplane_looks_past_at_most_four_nested_entries() {
    let cases: [(&[&str], bool); 7] = [
        (
            &[
                "10.0.0.1",
                "10.0.0.0/31",
                "10.0.0.0/30",
                "10.0.0.0/29",
                "10.0.0.0/28",
                "10.0.0.0/8",
            ],
            true,
        ),
        (
            &["10.0.0.1~", "10.0.0.0/31~", "10.0.0.0/30~", "10.0.0.0/8"],
            true,
        ),
        (
            &[
                "10.0.0.1~",
                "10.0.0.0/31~",
                "10.0.0.0/30~",
                "10.0.0.0/29~",
                "10.0.0.0/8",
            ],
            false,
        ),
        (
            &["10.0.0.1~", "10.0.0.0/31~", "10.0.0.0/30~", "10.0.0.0/29~"],
            true,
        ),
        (
            &[
                "10.0.0.1~",
                "10.0.0.0/31~",
                "10.0.0.0/30",
                "10.0.0.0/29~",
                "10.0.0.0/28~",
                "10.0.0.0/8",
            ],
            true,
        ),
        (
            &[
                "2001:db8::1~",
                "2001:db8::/64~",
                "2001:db8::/56~",
                "2001:db8::/48~",
                "::/0",
            ],
            false,
        ),
        // The families are looked up apart.
        (
            &[
                "10.0.0.1~",
                "10.0.0.0/31~",
                "10.0.0.0/30~",
                "10.0.0.0/29~",
                "::/0",
            ],
            true,
        ),
    ];
    for (entries, fits) in cases {
        let code = check_nesting(&[], &blocks(entries), now()).map_err(|finding| finding.code);
        let expected = if fits {
            Ok(())
        } else {
            Err(GuardCode::BlocklistNestingTooDeep)
        };
        assert_eq!(code, expected, "{entries:?}");
    }
}

fn allow(ip: &str, port: Option<i64>, expires_at: Option<Timestamp>) -> AllowlistEntry {
    let ports = port
        .map(|from| PortScope {
            proto: "tcp".into(),
            from,
            to: 0,
        })
        .into_iter()
        .collect();
    AllowlistEntry {
        ip: ip.into(),
        expires_at,
        ports,
        ..AllowlistEntry::default()
    }
}

#[test]
fn a_scoped_allowlist_entry_hides_what_lies_beyond_it() {
    let full = |ip: &str| allow(ip, None, None);
    let mut deep = vec![
        allow("192.0.2.10", Some(22), None),
        allow("192.0.2.10/31", Some(80), None),
        allow("192.0.2.8/30", Some(443), None),
        allow("192.0.2.8/29", Some(8080), None),
    ];
    assert_eq!(check_nesting(&deep, &[], now()), Ok(()));
    deep.push(full("192.0.0.0/8"));
    let finding = check_nesting(&deep, &[], now()).unwrap_err();
    assert_eq!(finding.code, GuardCode::AllowlistNestingTooDeep);
    deep[3] = full("192.0.2.8/29");
    assert_eq!(check_nesting(&deep, &[], now()), Ok(()));
}

#[test]
fn only_a_permanent_entry_that_passes_ssh_is_a_way_in() {
    let scoped = |proto: &str, from: i64, to: i64| AllowlistEntry {
        ports: vec![PortScope {
            proto: proto.into(),
            from,
            to,
        }],
        ..allow("198.51.100.7", None, None)
    };
    let cases: [(AllowlistEntry, &[u16], bool); 11] = [
        (allow("198.51.100.7", None, None), &[], true),
        (allow("198.51.100.7", None, later()), &[], false),
        (scoped("tcp", 5432, 0), &[], false),
        (scoped("tcp", 22, 0), &[], true),
        (scoped("udp", 22, 0), &[], false),
        (scoped("any", 1, 1024), &[], true),
        (scoped(" TCP ", 20, 25), &[], true),
        (scoped("tcp", 2222, 0), &[2222], true),
        (scoped("tcp", 22, 0), &[2222], false),
        (allow("198.51.100.7", Some(22), later()), &[], false),
        // What a map value that allows nothing reads back as.
        (scoped("none", 0, 0), &[], false),
    ];
    for (entry, ssh_ports, escapes) in cases {
        assert_eq!(
            lockout_escape(&entry, ssh_ports),
            escapes,
            "{:?} {ssh_ports:?}",
            entry.ports
        );
    }
}

#[test]
fn one_prefix_takes_one_set_of_ports_and_no_family_wide_one() {
    let check = |entries: &[AllowlistEntry]| {
        check_allowlist_ports(entries, now()).map_err(|finding| finding.code)
    };
    for spelling in [
        "0.0.0.0/0",
        "::/0",
        "0.0.0.0-255.255.255.255",
        "::ffff:0:0/96",
        "10.1.2.3/0",
    ] {
        let scoped = check(&[allow(spelling, Some(22), None)]);
        assert_eq!(
            scoped,
            Err(GuardCode::AllowlistWildcardScoped),
            "{spelling}"
        );
        assert_eq!(check(&[allow(spelling, None, None)]), Ok(()), "{spelling}");
    }
    let ssh = allow("10.0.0.0/24", Some(22), None);
    let other = |ip: &str, port| [ssh.clone(), allow(ip, port, None)];
    assert_eq!(
        check(&other("10.0.0.1/24", Some(80))),
        Err(GuardCode::InvalidPorts)
    );
    assert_eq!(
        check(&other("10.0.0.1/24", None)),
        Err(GuardCode::InvalidPorts)
    );
    assert_eq!(check(&other("10.0.0.1/24", Some(22))), Ok(()));
    // A range and an address share a /32.
    let shared = [
        allow("10.0.0.5-10.0.0.6", None, None),
        allow("10.0.0.5", Some(22), None),
    ];
    assert_eq!(check(&shared), Err(GuardCode::InvalidPorts));
    // An expired entry conflicts with nothing, and its scopes are still checked.
    assert_eq!(
        check(&[ssh.clone(), allow("10.0.0.1/24", None, Some(now()))]),
        Ok(())
    );
    assert_eq!(
        check(&[allow("10.0.0.1", Some(0), Some(now()))]),
        Err(GuardCode::InvalidPorts)
    );
    let named = check_allowlist_ports(&[allow("192.0.2.200/255.255.255.0", Some(0), None)], now());
    assert!(
        named
            .unwrap_err()
            .detail
            .starts_with("192.0.2.200/255.…: invalid allowlist ports")
    );
}

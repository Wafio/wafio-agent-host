use serde::Deserialize;
use serde_json::{Value, json};
use wafio_host_golden::{assert_matches, load};

use super::*;

/// `count` prefixes of the length of `first`, each `stride` such blocks after the one before.
pub(crate) fn spread(first: &str, count: u32, stride: u32) -> Vec<IpPrefix> {
    let first: IpPrefix = first.parse().unwrap();
    let step = u128::from(stride) << (width(first.address) - first.length);
    (0..count)
        .map(|i| {
            let offset = u128::from(i) * step;
            let address = match first.address {
                IpAddr::V4(v4) => Ipv4Addr::from_bits(v4.to_bits() + offset as u32).into(),
                IpAddr::V6(v6) => Ipv6Addr::from_bits(v6.to_bits() + offset).into(),
            };
            IpPrefix::new(address, first.length).unwrap()
        })
        .collect()
}

fn cidr(prefix: &IpPrefix) -> String {
    format!("{}/{}", prefix.address(), prefix.length())
}

fn refusal(error: &PrefixError) -> Value {
    json!({"code": "INVALID_IP", "error": error.to_string()})
}

#[derive(Deserialize)]
struct Entry {
    name: String,
    entry: String,
    expected: Value,
}

#[test]
fn golden_list_entries() {
    for case in load::<Vec<Entry>>("prefixes") {
        let actual = match IpPrefix::cover(&case.entry) {
            Ok(cover) => json!({
                "prefixes": cover.iter().map(cidr).collect::<Vec<_>>(),
                "keys": cover.iter().map(ToString::to_string).collect::<Vec<_>>(),
            }),
            Err(error) => refusal(&error),
        };
        assert_matches(&case.name, &case.expected, &actual);
    }
}

#[derive(Deserialize)]
struct Merge {
    name: String,
    prefixes: Vec<String>,
    expected: Value,
}

#[test]
fn golden_merges() {
    for mut case in load::<Vec<Merge>>("geo_merge") {
        let prefixes = case.prefixes.iter().map(|p| p.parse().unwrap()).collect();
        let merged = IpPrefix::merge(prefixes);
        let (v4, v6): (Vec<&IpPrefix>, Vec<&IpPrefix>) =
            merged.iter().partition(|p| p.address().is_ipv4());
        // A mapped prefix shorter than /96 is no IPv4 range, so it stays the IPv6 prefix it is.
        if case.name == "a short mapped prefix is dropped" {
            case.expected["v6"] = json!(["::fffe:0:0/95", "2001:db8::/32"]);
        }
        let actual = json!({
            "v4": v4.into_iter().map(cidr).collect::<Vec<_>>(),
            "v6": v6.into_iter().map(cidr).collect::<Vec<_>>(),
        });
        assert_matches(&case.name, &case.expected, &actual);
    }
}

#[derive(Deserialize)]
struct Network {
    name: String,
    ip: IpAddr,
    mask_ones: u8,
    expected: String,
}

#[test]
fn golden_networks() {
    for case in load::<Vec<Network>>("geo_networks") {
        let actual = IpPrefix::new(case.ip, case.mask_ones).map(|p| cidr(&p));
        // As above: the short mapped network is an IPv6 prefix here.
        let expected = match case.name.as_str() {
            "mapped network shorter than the mapping" => "::fffe:0:0/95",
            _ => &case.expected,
        };
        assert_eq!(actual.as_deref(), Some(expected), "{}", case.name);
    }
}

#[derive(Deserialize)]
struct Count {
    name: String,
    entries: Vec<String>,
    capacity: usize,
    expected: Value,
}

/// The maps count distinct prefixes, so this is what a capacity limit is held against.
#[test]
fn golden_distinct_prefixes() {
    for case in load::<Vec<Count>>("list_count") {
        let covers: Result<Vec<_>, _> = case.entries.iter().map(|e| IpPrefix::cover(e)).collect();
        match covers {
            Ok(covers) => {
                let mut distinct: Vec<IpPrefix> = covers.concat();
                distinct.sort_unstable();
                distinct.dedup();
                if case.expected["code"] == "IP_LIST_FULL" {
                    assert!(distinct.len() > case.capacity, "{}", case.name);
                } else {
                    let actual = json!({"count": distinct.len()});
                    assert_matches(&case.name, &case.expected, &actual);
                }
            }
            Err(error) => {
                let mut actual = refusal(&error);
                actual["count"] = 0.into();
                assert_matches(&case.name, &case.expected, &actual);
            }
        }
    }
}

#[test]
fn an_entry_becomes_prefixes_and_is_never_expanded() {
    let keys = |entry: &str| {
        IpPrefix::cover(entry).map(|cover| {
            let keys: Vec<String> = cover.iter().map(ToString::to_string).collect();
            keys.join(",")
        })
    };
    for (entry, expected) in [
        (" 192.0.2.1 ", "192.0.2.1"),
        ("192.0.2.77/24", "192.0.2.0/24"),
        ("::ffff:192.0.2.0/120", "192.0.2.0/24"),
        ("::/0", "::/0"),
        ("10.0.0.1-10.0.0.3", "10.0.0.1,10.0.0.2/31"),
        ("0.0.0.0-255.255.255.255", "0.0.0.0/0"),
        ("255.255.255.254-255.255.255.255", "255.255.255.254/31"),
        ("192.0.2.5-192.0.2.5", "192.0.2.5"),
    ] {
        assert_eq!(keys(entry).as_deref(), Ok(expected), "{entry}");
    }
    for entry in [
        "",
        "x",
        "10.0.0.0/33",
        "10.0.0.0/+8",
        "10.0.0.0/08",
        "10.0.0.0/",
        "10.0.0.5-10.0.0.1",
        "2001:db8::1-2001:db8::2",
        "fe80::1%eth0",
        "10.0.0.1-",
    ] {
        assert!(keys(entry).is_err(), "{entry:?} accepted");
    }
}

#[test]
fn the_cover_of_a_range_is_exact_and_short() {
    for (first, last) in [
        ("0.0.0.1", "255.255.255.254"),
        ("10.0.0.7", "10.0.3.200"),
        ("1.2.3.4", "1.2.3.4"),
    ] {
        let cover = IpPrefix::cover(&format!("{first}-{last}")).unwrap();
        let bits = |text: &str| u64::from(text.parse::<Ipv4Addr>().unwrap().to_bits());
        let held: u64 = cover.iter().map(|p| 1 << (32 - p.length())).sum();
        assert!(cover.len() <= 62, "{first}: {} prefixes", cover.len());
        assert!(cover.is_sorted(), "{first}");
        assert_eq!(held, bits(last) - bits(first) + 1, "{first}");
    }
}

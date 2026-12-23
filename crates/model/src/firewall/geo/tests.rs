use serde::Deserialize;
use serde_json::{Value, json};
use wafio_host_golden::{assert_matches, load};

use super::*;
use crate::ip::tests::spread;

#[derive(Deserialize)]
struct Name {
    name: String,
    field: String,
    input: String,
    expected: Value,
}

#[test]
fn golden_names() {
    for case in load::<Vec<Name>>("geo_names") {
        let value = match case.field.as_str() {
            "mode" => GeoMode::parse(&case.input).map(|mode| mode.as_str().to_owned()),
            _ => normalize_country(&case.input)
                .map(|code| String::from_utf8_lossy(&code).into_owned()),
        };
        let actual = json!({"ok": value.is_some(), "value": value.unwrap_or_default()});
        assert_matches(&case.name, &case.expected, &actual);
    }
}

/// Upper-casing before the length check would take the two bytes of a long s for a one-letter code.
#[test]
fn a_letter_that_uppercases_to_ascii_is_no_country() {
    for code in ["\u{17f}", "\u{131}", "I\u{17f}"] {
        assert_eq!(normalize_country(code), None, "{code}");
    }
}

#[derive(Deserialize)]
struct Capacity {
    name: String,
    blocks: Blocks,
    expected: Value,
}

#[derive(Deserialize)]
struct Blocks {
    first: String,
    count: u32,
    stride: u32,
}

#[test]
fn golden_capacity() {
    for case in load::<Vec<Capacity>>("geo_capacity") {
        let ranges = spread(&case.blocks.first, case.blocks.count, case.blocks.stride);
        let actual = match geo_ranges_fit(ranges) {
            Ok(_) => json!({}),
            Err(finding) => json!({"code": finding.code, "error": finding.detail}),
        };
        assert_matches(&case.name, &case.expected, &actual);
    }
}

#[test]
fn ranges_are_counted_after_merging_and_come_back_by_family() {
    // Neighbours merge in pairs, so twice the capacity still fits.
    let mut ranges = spread("10.0.0.0/32", 2 * RANGES_PER_FAMILY as u32, 1);
    ranges.push("2001:db8::/32".parse().unwrap());
    let (v4, v6) = geo_ranges_fit(ranges).unwrap();
    assert_eq!((v4.len(), v6.len()), (1, 1));
}

#[test]
fn the_ipv6_table_fills_on_its_own() {
    let ranges = spread("2001:db8::/128", RANGES_PER_FAMILY as u32 + 1, 2);
    let finding = geo_ranges_fit(ranges).unwrap_err();
    assert_eq!(finding.code, GuardCode::GeoRangesExceedCapacity);
}

#[derive(Deserialize)]
struct Table {
    name: String,
    expected: Value,
}

#[test]
fn golden_table_capacity() {
    let tables = load::<Vec<Table>>("tables");
    let capacities = &tables
        .iter()
        .find(|t| t.name == "capacities")
        .unwrap()
        .expected;
    assert_eq!(capacities["geo_ranges_per_family"], RANGES_PER_FAMILY);
}

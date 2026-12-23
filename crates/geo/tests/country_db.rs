mod mmdb;

use std::{fs, net::IpAddr, path::Path};

use mmdb::{Mmdb, Value};
use tempfile::TempDir;
use wafio_host_geo::{CountryCode, CountryDb, GeoError};

fn code(text: &str) -> CountryCode {
    text.parse().unwrap()
}

fn countries() -> Mmdb {
    Mmdb::new("DBIP-Country-Lite", 6)
        .country("1.2.0.0/16", "ID")
        .country("5.6.7.0/24", "sg")
        .country("2001:db8::/32", "ID")
        .country("2a00::/16", "DE")
        .alias_of_ipv4("::ffff:0:0/96")
}

fn open(dir: &TempDir, database: Mmdb) -> CountryDb {
    let path = dir.path().join("country.mmdb");
    database.write(&path);
    CountryDb::open(&path).unwrap()
}

fn of(db: &CountryDb, ip: &str) -> Option<String> {
    let ip: IpAddr = ip.parse().unwrap();
    db.country(ip).map(|code| code.to_string())
}

fn networks(db: &CountryDb, wanted: &[&str]) -> Result<Vec<String>, GeoError> {
    let wanted: Vec<_> = wanted.iter().map(|text| code(text)).collect();
    let mut found = Vec::new();
    db.for_each_network(&wanted, &mut |address, prefix, country| {
        found.push(format!("{address}/{prefix} {country}"));
    })?;
    Ok(found)
}

#[test]
fn an_address_has_the_country_of_its_network() {
    let dir = TempDir::new().unwrap();
    let db = open(&dir, countries());
    for (ip, country) in [
        ("1.2.3.4", Some("ID")),
        ("::ffff:1.2.3.4", Some("ID")),
        ("::1.2.3.4", Some("ID")),
        ("5.6.7.255", Some("SG")),
        ("2001:db8::1", Some("ID")),
        ("2a00::1", Some("DE")),
        ("5.6.8.0", None),
        ("2001:db9::1", None),
    ] {
        assert_eq!(of(&db, ip).as_deref(), country, "{ip}");
    }
}

#[test]
fn the_walk_visits_each_network_of_the_wanted_countries_once() {
    let dir = TempDir::new().unwrap();
    let db = open(&dir, countries());
    assert_eq!(
        networks(&db, &["ID", "SG"]).unwrap(),
        ["1.2.0.0/16 ID", "5.6.7.0/24 SG", "2001:db8::/32 ID"]
    );
    assert_eq!(networks(&db, &["FR"]).unwrap(), [] as [&str; 0]);
    assert_eq!(networks(&db, &[]).unwrap(), [] as [&str; 0]);
}

#[test]
fn a_mapped_block_with_records_of_its_own_is_walked_as_ipv4() {
    let dir = TempDir::new().unwrap();
    let database = Mmdb::new("GeoLite2-Country", 6)
        .country("1.0.0.0/8", "ID")
        .country("::ffff:9.9.0.0/112", "ID");
    let db = open(&dir, database);
    assert_eq!(
        networks(&db, &["ID"]).unwrap(),
        ["1.0.0.0/8 ID", "9.9.0.0/16 ID"]
    );
}

#[test]
fn an_ipv4_database_knows_no_ipv6_address() {
    let dir = TempDir::new().unwrap();
    let db = open(
        &dir,
        Mmdb::new("GeoIP2-Country", 4).country("1.2.0.0/16", "ID"),
    );
    assert_eq!(of(&db, "1.2.3.4").as_deref(), Some("ID"));
    assert_eq!(of(&db, "::ffff:1.2.3.4").as_deref(), Some("ID"));
    assert_eq!(of(&db, "2001:db8::1"), None);
    assert_eq!(networks(&db, &["ID"]).unwrap(), ["1.2.0.0/16 ID"]);
}

#[test]
fn the_walk_reads_the_file_that_is_there_now() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("country.mmdb");
    let db = open(&dir, countries());
    Mmdb::new("DBIP-Country-Lite", 6)
        .country("9.0.0.0/8", "ID")
        .write(&path);
    assert_eq!(networks(&db, &["ID"]).unwrap(), ["9.0.0.0/8 ID"]);
    assert_eq!(of(&db.clone(), "1.2.3.4").as_deref(), Some("ID"));

    fs::remove_file(&path).unwrap();
    assert!(matches!(networks(&db, &["ID"]), Err(GeoError::Open(_))));
    assert_eq!(of(&db, "1.2.3.4").as_deref(), Some("ID"));
}

#[test]
fn a_database_without_countries_does_not_open() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("country.mmdb");
    let db = open(&dir, countries());
    for database_type in ["GeoLite2-ASN", "GeoIP2-ISP", "GeoIP2-Domain"] {
        Mmdb::new(database_type, 6)
            .country("1.2.0.0/16", "ID")
            .write(&path);
        assert!(matches!(CountryDb::open(&path), Err(GeoError::Open(_))));
        // One already open keeps its ranges when the file is swapped for such a database.
        assert!(matches!(networks(&db, &["ID"]), Err(GeoError::Open(_))));
    }
}

#[test]
fn a_file_that_is_not_a_known_database_does_not_open() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("country.mmdb");
    let open = |path: &Path| CountryDb::open(path).err().map(|error| error.to_string());

    assert!(open(&path).is_some(), "a missing file");
    fs::write(&path, "").unwrap();
    assert!(open(&path).is_some(), "an empty file");
    fs::write(&path, "<html>").unwrap();
    assert!(open(&path).is_some(), "a web page");
    Mmdb::new("some-vendor", 6)
        .country("1.2.0.0/16", "ID")
        .write(&path);
    let message = open(&path).unwrap();
    assert!(
        message.contains("unsupported database type \"some-vendor\""),
        "{message}"
    );
}

#[test]
fn a_damaged_database_fails_the_walk() {
    let dir = TempDir::new().unwrap();
    let cycle = open(&dir, countries().cycle("128.0.0.0/1"));
    assert_eq!(of(&cycle, "200.0.0.1"), None);
    assert!(matches!(networks(&cycle, &["ID"]), Err(GeoError::Read(_))));

    let record = Value::Map(vec![("country", Value::Text("ID"))]);
    let undecodable = open(&dir, countries().record("9.0.0.0/8", record));
    assert_eq!(of(&undecodable, "9.0.0.1"), None);
    assert!(matches!(
        networks(&undecodable, &["ID"]),
        Err(GeoError::Read(_))
    ));
}

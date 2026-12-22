use serde::Deserialize;
use serde_json::{Value, json};
use wafio_host_geo::CountryCode;
use wafio_host_golden::{assert_matches, load};

#[test]
fn golden_countries() {
    #[derive(Deserialize)]
    struct Listed {
        name: String,
        country: String,
    }
    let table = load::<Vec<Listed>>("countries");
    for listed in &table {
        let code: CountryCode = listed.name.parse().unwrap();
        assert_eq!(code.name(), Some(listed.country.as_str()), "{code}");
        assert!(code.is_listed(), "{code}");
    }
    let letters = b'A'..=b'Z';
    let listed = letters
        .clone()
        .flat_map(|first| letters.clone().map(move |second| [first, second]))
        .filter(|&pair| CountryCode::new(pair).is_some_and(CountryCode::is_listed));
    assert_eq!(listed.count(), table.len());
}

#[test]
fn golden_country_lookups() {
    #[derive(Deserialize)]
    struct Lookup {
        name: String,
        code: String,
        expected: Value,
    }
    for lookup in load::<Vec<Lookup>>("country_lookups") {
        // A name is looked up for the trimmed text, validity is that of the text as it is.
        let name = lookup.code.trim().parse().ok().and_then(CountryCode::name);
        let valid = lookup.code.parse().is_ok_and(CountryCode::is_listed);
        let actual = json!({ "country": name.unwrap_or_default(), "valid": valid });
        assert_matches(&lookup.name, &lookup.expected, &actual);
    }
}

#[test]
fn a_code_is_two_ascii_letters_in_upper_case() {
    assert_eq!(CountryCode::new(*b"id").unwrap().as_str(), "ID");
    assert_eq!("sG".parse::<CountryCode>().unwrap().to_string(), "SG");
    for text in ["", "I", "IDN", " ID", "I1", "é", "—"] {
        assert!(text.parse::<CountryCode>().is_err(), "{text:?}");
    }
    assert_eq!(CountryCode::new(*b"A1"), None);
}

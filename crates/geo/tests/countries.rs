use wafio_host_geo::CountryCode;

#[test]
fn a_code_is_two_ascii_letters_in_upper_case() {
    assert_eq!(CountryCode::new(*b"id").unwrap().as_str(), "ID");
    assert_eq!("sG".parse::<CountryCode>().unwrap().to_string(), "SG");
    for text in ["", "I", "IDN", " ID", "I1", "é", "—"] {
        assert!(text.parse::<CountryCode>().is_err(), "{text:?}");
    }
    assert_eq!(CountryCode::new(*b"A1"), None);
}

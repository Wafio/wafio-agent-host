use super::*;

#[test]
fn text_and_time_agree() {
    for (text, nanos) in [
        ("1970-01-01T00:00:00Z", 0),
        ("1969-12-31T23:59:59.5Z", -500_000_000),
        ("2026-12-18T03:04:05.000000001Z", 1_797_563_045_000_000_001),
        ("2024-02-29T12:00:00.25Z", 1_709_208_000_250_000_000),
    ] {
        let time = Timestamp::from_unix_nanos(nanos);
        assert_eq!(time.to_string(), text);
        assert_eq!(text.parse(), Ok(time));
        assert_eq!(time.unix_nanos(), nanos);
    }
}

#[test]
fn every_day_of_eight_centuries_survives() {
    for day in -146_097..146_097 {
        let (year, month, date) = civil_from_days(day);
        assert_eq!(days_from_civil(year, month, date), day);
        assert!((1..=days_in_month(year, month)).contains(&date));
    }
}

#[test]
fn zero_time_is_year_one() {
    assert_eq!(Timestamp::default().to_string(), "0001-01-01T00:00:00Z");
    assert!(
        "0001-01-01T00:00:00Z"
            .parse::<Timestamp>()
            .unwrap()
            .is_zero()
    );
}

#[test]
fn offsets_become_utc() {
    let time: Timestamp = "2026-12-18T07:00:00.123456789+07:00".parse().unwrap();
    assert_eq!(time.to_string(), "2026-12-18T00:00:00.123456789Z");
    let time: Timestamp = "2026-12-17T19:30:00-04:30".parse().unwrap();
    assert_eq!(time.to_string(), "2026-12-18T00:00:00Z");
}

#[test]
fn spellings_go_accepts() {
    for (text, expected) in [
        ("1937-08-31T0:23:40Z", "1937-08-31T00:23:40Z"),
        ("1928-10-15T08:16:07,5Z", "1928-10-15T08:16:07.5Z"),
        ("2020-08-28T15:41:10+07:60", "2020-08-28T07:41:10Z"),
        ("2026-12-18T00:00:00+24:00", "2026-12-17T00:00:00Z"),
    ] {
        let time: Result<Timestamp, _> = text.parse();
        assert_eq!(
            time.map(|time| time.to_string()).as_deref(),
            Ok(expected),
            "{text}"
        );
    }
}

#[test]
fn other_texts_are_refused() {
    for text in [
        "",
        "2026-12-18",
        "2026-12-18T03:04:05",
        "2026-12-18 03:04:05Z",
        "2026-13-18T03:04:05Z",
        "2026-02-29T03:04:05Z",
        "2026-12-18T24:04:05Z",
        "2026-12-18T03:04:60Z",
        "2026-12-18T03:04:05.Z",
        "2026-12-18T03:04:05+7:00",
        "2026-12-18T03:04:05+25:00",
        "2026-12-18T03:04:05+07:61",
        "2026-12-18T:04:05Z",
        "2026-12-18T003:04:05Z",
        "2026-12-18T03:4:05Z",
        "2026-12-18T03:04:05Zx",
        "+026-12-18T03:04:05Z",
        "2026-12-18T03:04:0\u{e9}Z",
    ] {
        assert_eq!(
            text.parse::<Timestamp>(),
            Err(ParseTimestampError),
            "{text}"
        );
    }
}

#[test]
fn json_is_a_string() {
    let time: Timestamp = serde_json::from_str("\"2026-12-18T03:04:05.5Z\"").unwrap();
    assert_eq!(
        serde_json::to_string(&time).unwrap(),
        "\"2026-12-18T03:04:05.5Z\""
    );
    assert!(serde_json::from_str::<Timestamp>("5").is_err());
}

#[test]
fn differences_and_sums() {
    let early = Timestamp::from_unix_nanos(1_900_000_000);
    let late = Timestamp::from_unix_nanos(3_100_000_000);
    let gap = Duration::from_millis(1200);
    assert_eq!(late.saturating_since(early), gap);
    assert_eq!(early.saturating_since(late), Duration::ZERO);
    assert_eq!(early.checked_add(gap), Some(late));
    assert_eq!(late.checked_add(Duration::MAX), None);
}

#[test]
fn system_time_before_the_epoch() {
    let time = UNIX_EPOCH - Duration::from_millis(1500);
    assert_eq!(Timestamp::from(time).unix_nanos(), -1_500_000_000);
    assert_eq!(Timestamp::from(UNIX_EPOCH).unix_nanos(), 0);
}

use std::path::Path;

use serde_json::{Value, json};

use super::*;

fn matches(expected: Value, actual: Value) -> bool {
    difference(&expected, &actual).is_none()
}

#[test]
fn empty_values_are_equal_and_nothing_else_is() {
    for a in [json!(null), json!([]), json!({})] {
        for b in [json!(null), json!([]), json!({})] {
            assert!(matches(json!({ "list": a }), json!({ "list": b })));
        }
        for other in [json!(0), json!(""), json!(false), json!([null])] {
            assert!(!matches(a.clone(), other.clone()));
            assert!(!matches(other, a.clone()));
        }
    }
    assert!(!matches(json!({ "list": null }), json!({})));
    assert!(!matches(json!({}), json!({ "list": null })));
}

#[test]
fn numbers_are_equal_by_value() {
    assert!(matches(json!(150), json!(150.0)));
    assert!(!matches(json!(150), json!(150.5)));
    assert!(!matches(
        json!(9_007_199_254_740_993_u64),
        json!(9_007_199_254_740_992_u64)
    ));
    assert!(!matches(json!("1"), json!(1)));
}

#[test]
fn placeholders_stand_for_what_depends_on_the_run() {
    assert!(matches(json!("<batch_id>"), json!("5f0c")));
    assert!(!matches(json!("<batch_id>"), json!("")));
    assert!(matches(json!("<nonzero>"), json!(12)));
    assert!(!matches(json!("<nonzero>"), json!(0)));
    assert!(!matches(json!("<nonzero>"), json!("12")));
    assert!(matches(json!("<uptime>"), json!(0.0)));
    assert!(!matches(json!("<kernel>"), json!(6)));
    assert!(!matches(json!("<html>"), json!("other")));

    let error = json!("refused: <decode error>; at <now>; the rest stays");
    assert!(matches(
        error.clone(),
        json!("refused: line 1; col 2; at 10:00; the rest stays")
    ));
    for text in [
        "refused: ; at 10:00; the rest stays",
        "refused: x; at 10:00; the rest",
        "x",
    ] {
        assert!(!matches(error.clone(), json!(text)));
    }
}

#[test]
fn a_difference_names_its_place() {
    let expected = json!({ "events": [{ "pid": 1 }, { "pid": 2 }] });
    let cases = [
        (
            json!({ "events": [{ "pid": 1 }, { "pid": 3 }] }),
            "value/events/1/pid: expected 2, got 3",
        ),
        (
            json!({ "events": [{ "pid": 1 }, { "uid": 2, "pid": 2 }] }),
            "value/events/1/uid: not in the golden file",
        ),
        (json!({}), "value/events: missing"),
        (
            json!({ "events": [{ "pid": 1 }] }),
            "value/events: expected [",
        ),
    ];
    for (actual, start) in cases {
        let difference = difference(&expected, &actual).unwrap();
        assert!(difference.starts_with(start), "{difference}");
    }
}

#[test]
fn a_file_gives_cases_with_the_value_the_port_must_return() {
    let cases: Vec<Case<String>> = load_in_dir("example", Path::new("/tmp/x"));
    assert_eq!(cases[0].input, "/tmp/x/a");
    cases[0].check(&"/tmp/x/b");
    cases[1].check(&json!({ "severity": 0 }));
    assert_eq!(load::<Vec<Case>>("example")[0].input, "$DIR/a");
}

#[test]
#[should_panic(expected = "as in Go: value: expected")]
fn a_failed_check_names_the_case() {
    load::<Vec<Case>>("example")[0].check(&"b");
}

//! The one rule by which a value of the port equals a golden value.

use serde_json::{Number, Value};

/// Placeholders of the golden files for text that depends on the run. Each stands for any text that is not empty.
const TEXT: [&str; 6] = [
    "<batch_id>",
    "<decode error>",
    "<kernel>",
    "<now>",
    "<os error>",
    "<saved_at>",
];

/// The first difference, or `None` when `actual` matches.
///
/// `null`, `[]` and `{}` are equal: Go writes `null` for a list nobody filled. A missing key is a difference.
pub fn difference(expected: &Value, actual: &Value) -> Option<String> {
    compare("value", expected, actual)
}

fn compare(path: &str, expected: &Value, actual: &Value) -> Option<String> {
    let equal = match (expected, actual) {
        _ if is_empty(expected) && is_empty(actual) => true,
        (Value::Object(expected), Value::Object(actual)) => {
            if let Some(key) = actual.keys().find(|key| !expected.contains_key(*key)) {
                return Some(format!("{path}/{key}: not in the golden file"));
            }
            return expected.iter().find_map(|(key, expected)| {
                let path = format!("{path}/{key}");
                match actual.get(key) {
                    Some(actual) => compare(&path, expected, actual),
                    None => Some(format!("{path}: missing, expected {expected}")),
                }
            });
        }
        (Value::Array(expected), Value::Array(actual)) if expected.len() == actual.len() => {
            return expected.iter().zip(actual).enumerate().find_map(
                |(index, (expected, actual))| compare(&format!("{path}/{index}"), expected, actual),
            );
        }
        (Value::Number(expected), Value::Number(actual)) => numbers_equal(expected, actual),
        (Value::String(expected), Value::Number(actual)) => match expected.as_str() {
            "<uptime>" => true,
            "<nonzero>" => actual.as_f64() != Some(0.0),
            _ => false,
        },
        (Value::String(expected), Value::String(actual)) => text_matches(expected, actual),
        _ => expected == actual,
    };
    (!equal).then(|| format!("{path}: expected {expected}, got {actual}"))
}

fn is_empty(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::Array(list) => list.is_empty(),
        Value::Object(map) => map.is_empty(),
        _ => false,
    }
}

/// Go writes the float 150 as `150`, serde_json as `150.0`. Integers stay exact.
fn numbers_equal(a: &Number, b: &Number) -> bool {
    a == b || (a.is_f64() || b.is_f64()) && a.as_f64() == b.as_f64()
}

fn text_matches(pattern: &str, text: &str) -> bool {
    let first = TEXT
        .iter()
        .filter_map(|placeholder| Some((pattern.find(placeholder)?, placeholder.len())))
        .min();
    let Some((start, len)) = first else {
        return pattern == text;
    };
    let Some(rest) = text.strip_prefix(&pattern[..start]) else {
        return false;
    };
    let pattern = &pattern[start + len..];
    rest.char_indices()
        .any(|(at, char)| text_matches(pattern, &rest[at + char.len_utf8()..]))
}

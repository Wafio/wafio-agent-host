//! Reads the golden files of the crate under test and compares JSON with them. Only ever a dev-dependency.
//!
//! The Go agent writes the files, see `internal/golden`. JSON inside a string is compared as text: where Go writes
//! `null` for an empty list, parse both sides first.

#![forbid(unsafe_code)]

mod compare;

use std::{fs, path::Path};

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;

pub use compare::difference;

/// One entry of a golden file.
#[derive(Clone, Debug, Deserialize)]
pub struct Case<I = Value> {
    pub name: String,
    pub input: I,
    expected: Value,
    /// Set where this port differs from the Go agent on purpose.
    differs: Option<Differs>,
}

#[derive(Clone, Debug, Deserialize)]
struct Differs {
    expected: Value,
}

impl<I> Case<I> {
    pub fn expected(&self) -> &Value {
        self.differs
            .as_ref()
            .map_or(&self.expected, |differs| &differs.expected)
    }

    /// Panics with the name of the case and the first difference.
    #[track_caller]
    pub fn check(&self, actual: &impl Serialize) {
        assert_matches(&self.name, self.expected(), actual);
    }
}

/// Reads `tests/golden/<file>.json`; cargo runs a test in the directory of its crate.
#[track_caller]
pub fn load<T: DeserializeOwned>(file: &str) -> T {
    parse(file, &read(file))
}

/// As [`load`], with `$DIR` replaced by `dir`.
#[track_caller]
pub fn load_in_dir<T: DeserializeOwned>(file: &str, dir: &Path) -> T {
    let dir = dir.to_str().expect("a UTF-8 path");
    parse(file, &read(file).replace("$DIR", dir))
}

/// [`Case::check`] for files of another shape.
#[track_caller]
pub fn assert_matches(name: &str, expected: &Value, actual: &impl Serialize) {
    let actual = serde_json::to_value(actual).expect("the value serialises");
    if let Some(difference) = difference(expected, &actual) {
        panic!("{name}: {difference}");
    }
}

#[track_caller]
fn read(file: &str) -> String {
    let path = format!("tests/golden/{file}.json");
    fs::read_to_string(&path).unwrap_or_else(|error| panic!("{path}: {error}"))
}

#[track_caller]
fn parse<T: DeserializeOwned>(file: &str, text: &str) -> T {
    serde_json::from_str(text).unwrap_or_else(|error| panic!("{file}: {error}"))
}

#[cfg(test)]
mod tests;

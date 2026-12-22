#![allow(
    unused_variables,
    dead_code,
    reason = "stub: remove with the first real body"
)]

use std::{fmt, str::FromStr};

use thiserror::Error;

/// An ISO 3166-1 alpha-2 code in upper case.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CountryCode([u8; 2]);

#[derive(Clone, Debug, PartialEq, Eq, Error)]
#[error("country codes must be ISO 3166-1 alpha-2 (two letters)")]
pub struct InvalidCountryCode;

impl CountryCode {
    /// `None` unless both bytes are ASCII letters.
    pub fn new(letters: [u8; 2]) -> Option<Self> {
        todo!()
    }

    pub fn as_str(&self) -> &str {
        todo!()
    }
}

impl FromStr for CountryCode {
    type Err = InvalidCountryCode;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        todo!()
    }
}

impl fmt::Display for CountryCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

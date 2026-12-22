//! Countries of addresses from an mmdb file, and the download of that file.

// One function maps the database; everything else is safe.
#![deny(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

mod country;
mod db;
pub mod fetch;
mod names;

pub use country::{CountryCode, InvalidCountryCode};
pub use db::{CountryDb, GeoError};

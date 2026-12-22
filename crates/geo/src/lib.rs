//! Countries of addresses from an mmdb file, and the download of that file.

#![forbid(unsafe_code)]

mod country;
mod db;
pub mod fetch;

pub use country::{CountryCode, InvalidCountryCode};
pub use db::{CountryDb, GeoError};

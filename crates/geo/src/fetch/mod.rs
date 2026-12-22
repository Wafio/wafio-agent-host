//! Downloads the country database: DB-IP Lite without a key, MaxMind GeoLite2 with one.

#![allow(
    unused_variables,
    dead_code,
    reason = "stub: remove with the first real body"
)]

mod archive;
mod http;

use std::{io, path::PathBuf};

use thiserror::Error;

/// The set of databases an agent needs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Profile {
    /// The country database only.
    #[default]
    HostAgent,
}

/// Takes the database name and the month.
pub const DB_IP_URL: &str = "https://download.db-ip.com/free/dbip-%s-lite-%s.mmdb.gz";
/// Takes the database name and the licence key.
pub const MAXMIND_URL: &str =
    "https://download.maxmind.com/app/geoip_download?edition_id=%s&license_key=%s&suffix=tar.gz";

/// DB-IP publishes one file a month.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Month {
    pub year: u16,
    /// 1 to 12.
    pub month: u8,
}

#[derive(Clone)]
pub struct Request {
    /// The database lands in `geoip/` below it.
    pub dir: PathBuf,
    pub profile: Profile,
    /// Component names separated by commas; `None` takes the whole profile.
    pub only: Option<String>,
    /// Downloads again when the file exists.
    pub force: bool,
    pub maxmind_key: Option<String>,
    /// [`DB_IP_URL`] outside tests. Each `%s` is replaced in order.
    pub db_ip_url: String,
    /// [`MAXMIND_URL`] outside tests.
    pub maxmind_url: String,
    /// The month of today; the one before it is tried next.
    pub today: Month,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    pub components: Vec<Component>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Component {
    pub name: &'static str,
    pub path: PathBuf,
    /// 0 when the file was there and stays.
    pub written_bytes: u64,
}

/// No text holds the licence key, which is part of the MaxMind address.
#[derive(Debug, Error)]
pub enum FetchError {
    #[error("component {0:?} is not available on the host agent (only geoip-country)")]
    UnknownComponent(String),
    #[error("download from {host}: {reason}")]
    Download { host: String, reason: String },
    #[error("the download holds no country database: {0}")]
    Content(String),
    #[error("write {path}: {source}")]
    Write { path: PathBuf, source: io::Error },
}

pub async fn run(request: &Request) -> Result<Report, FetchError> {
    todo!()
}

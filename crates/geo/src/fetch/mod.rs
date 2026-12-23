//! Downloads the country database: DB-IP Lite without a key, MaxMind GeoLite2 with one.

mod archive;
mod http;
mod proxy;
mod replace;
mod source;
mod tar;
#[cfg(test)]
mod tests;

use std::{
    fmt, fs, io,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
};

use thiserror::Error;

use self::{
    http::{Client, Limits},
    replace::Check,
    source::Database,
};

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

/// Where the databases go when [`Request::dir`] is empty.
const DEFAULT_DIR: &str = "security-data";

/// DB-IP publishes one file a month.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Month {
    pub year: u16,
    /// 1 to 12.
    pub month: u8,
}

impl Month {
    fn previous(self) -> Self {
        match self.month {
            2.. => Self {
                month: self.month - 1,
                ..self
            },
            _ => Self {
                year: self.year.saturating_sub(1),
                month: 12,
            },
        }
    }
}

impl fmt::Display for Month {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04}-{:02}", self.year, self.month)
    }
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
    /// The forward proxy of HTTPS downloads, `http://[user:password@]host:port` or `host:port`: `HTTPS_PROXY`, else
    /// `https_proxy`.
    pub proxy: Option<String>,
    /// The hosts reached without it, comma-separated: `NO_PROXY`, else `no_proxy`.
    pub no_proxy: Option<String>,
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
    check_only(request.only.as_deref())?;
    let database = match request.profile {
        Profile::HostAgent => &Database::COUNTRY,
    };
    let client = Client::system(Limits::DEFAULT)
        .proxied(request.proxy.as_deref(), request.no_proxy.as_deref());
    let component = fetch(request, database, &client, country_database).await?;
    Ok(Report {
        components: vec![component],
    })
}

/// The profile holds one component, so `only` selects nothing: a name it does not hold stops before any download.
fn check_only(only: Option<&str>) -> Result<(), FetchError> {
    only.unwrap_or_default()
        .split(',')
        .map(|name| name.trim().to_lowercase())
        .find(|name| !matches!(name.as_str(), "" | "geoip-country" | "geoip"))
        .map_or(Ok(()), |name| Err(FetchError::UnknownComponent(name)))
}

/// A damaged or wrong file of the provider would leave the next start without a database.
fn country_database(path: &Path) -> Result<(), String> {
    crate::db::verify(path).map_err(|error| error.to_string())
}

/// Downloads one database, or keeps the file that is already there.
async fn fetch(
    request: &Request,
    database: &Database,
    client: &Client,
    check: Check,
) -> Result<Component, FetchError> {
    let root = match request.dir.as_os_str().is_empty() {
        true => Path::new(DEFAULT_DIR),
        false => &request.dir,
    };
    let directory = root.join("geoip");
    let path = directory.join(database.file);
    // An empty file is what a full disk leaves behind: it does not count as a database.
    let kept =
        !request.force && fs::metadata(&path).is_ok_and(|file| file.is_file() && file.len() > 0);
    let written_bytes = if kept {
        0
    } else {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(&directory)
            .map_err(|source| FetchError::Write {
                path: directory.clone(),
                source,
            })?;
        let download = source::download(client, request, database).await?;
        let target = path.clone();
        tokio::task::spawn_blocking(move || replace::replace(&target, &download, check))
            .await
            .map_err(|error| FetchError::Write {
                path: path.clone(),
                source: io::Error::other(error),
            })??
    };
    Ok(Component {
        name: database.component,
        path,
        written_bytes,
    })
}

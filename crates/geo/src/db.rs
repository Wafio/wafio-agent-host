use std::{net::IpAddr, path::Path, sync::Arc};

use maxminddb::{LookupResult, MaxMindDbError, Mmap, Reader, path};
use thiserror::Error;

use crate::CountryCode;

#[derive(Debug, Error)]
pub enum GeoError {
    #[error("open the country database: {0}")]
    Open(#[source] MaxMindDbError),
    #[error("read the country database: {0}")]
    Read(#[source] MaxMindDbError),
}

/// The file stays on disk and is read page by page. Clones share the mapping.
#[derive(Clone)]
pub struct CountryDb {
    path: Arc<Path>,
    reader: Arc<Reader<Mmap>>,
    /// False for the ASN, ISP and other databases that name no country.
    has_countries: bool,
}

impl CountryDb {
    /// Replace the file by a rename only, as the download does: a write in place changes the data under the reader, and
    /// a truncation ends the process.
    pub fn open(path: &Path) -> Result<Self, GeoError> {
        let (reader, has_countries) = load(path)?;
        Ok(Self {
            path: path.into(),
            reader: Arc::new(reader),
            has_countries,
        })
    }

    /// The country of an address, from the file that was there at [`CountryDb::open`].
    pub fn country(&self, ip: IpAddr) -> Option<CountryCode> {
        if !self.has_countries {
            return None;
        }
        // An IPv4-mapped address is an IPv4 client, wherever the database keeps its mapped block.
        let found = self.reader.lookup(ip.to_canonical()).ok()?;
        country_of(&found).ok().flatten()
    }

    /// Visits the address and prefix length of each network of the wanted countries.
    ///
    /// Reads the file that is at the path now, not the one mapped at [`CountryDb::open`], so ranges resolved after a
    /// download come from the new database without a restart.
    ///
    /// A corrupt file can end the walk with [`MaxMindDbError::ResourceLimit`] after it visited some networks. That is a bad
    /// database like any other error here: keep the ranges in force and log it.
    pub fn for_each_network(
        &self,
        wanted: &[CountryCode],
        visit: &mut dyn FnMut(IpAddr, u8, CountryCode),
    ) -> Result<(), GeoError> {
        if wanted.is_empty() {
            return Ok(());
        }
        let (reader, _) = load(&self.path)?;
        for found in reader
            .networks(Default::default())
            .map_err(GeoError::Read)?
        {
            let found = found.map_err(GeoError::Read)?;
            // A record that cannot be decoded fails the walk: a range set with holes must not replace a whole one.
            let country = country_of(&found).map_err(GeoError::Read)?;
            let Some(country) = country.filter(|country| wanted.contains(country)) else {
                continue;
            };
            let network = found.network().map_err(GeoError::Read)?;
            let (address, prefix) = unmapped(network.ip(), network.prefix());
            visit(address, prefix, country);
        }
        Ok(())
    }
}

fn country_of<S: AsRef<[u8]>>(
    found: &LookupResult<'_, S>,
) -> Result<Option<CountryCode>, MaxMindDbError> {
    let code: Option<&str> = found.decode_path(&path!["country", "iso_code"])?;
    Ok(code.and_then(|code| code.parse().ok()))
}

/// An IPv4-mapped network as the IPv4 network it stands for, which is the form the range tables hold.
fn unmapped(address: IpAddr, prefix: u8) -> (IpAddr, u8) {
    if let IpAddr::V6(v6) = address
        && let Some(v4) = v6.to_ipv4_mapped()
        && let Some(prefix) = prefix.checked_sub(96)
    {
        return (v4.into(), prefix);
    }
    (address, prefix)
}

fn load(path: &Path) -> Result<(Reader<Mmap>, bool), GeoError> {
    let reader = map(path).map_err(GeoError::Open)?;
    let database_type = &reader.metadata().database_type;
    let has_countries = has_countries(database_type).ok_or_else(|| {
        let message = format!("unsupported database type {database_type:?}");
        GeoError::Open(MaxMindDbError::invalid_database(message))
    })?;
    Ok((reader, has_countries))
}

/// Whether the records of a database type name a country; `None` for a type MaxMind and DB-IP do not publish.
fn has_countries(database_type: &str) -> Option<bool> {
    match database_type {
        "GeoLite2-Country"
        | "GeoIP2-Country"
        | "DBIP-Country-Lite"
        | "DBIP-Country"
        | "GeoLite2-City"
        | "GeoIP2-City"
        | "GeoIP2-City-Africa"
        | "GeoIP2-City-Asia-Pacific"
        | "GeoIP2-City-Europe"
        | "GeoIP2-City-North-America"
        | "GeoIP2-City-South-America"
        | "GeoIP2-Precision-City"
        | "GeoIP-City-Redacted-US"
        | "DBIP-City-Lite"
        | "DBIP-Location (compat=City)"
        | "GeoIP2-Enterprise"
        | "GeoIP-Enterprise-Redacted-US"
        | "DBIP-ISP (compat=Enterprise)"
        | "DBIP-Location-ISP (compat=Enterprise)" => Some(true),
        "GeoLite2-ASN"
        | "DBIP-ASN-Lite (compat=GeoLite2-ASN)"
        | "GeoIP2-ISP"
        | "GeoIP2-Precision-ISP"
        | "GeoIP2-Domain"
        | "GeoIP2-Connection-Type"
        | "GeoIP2-Anonymous-IP" => Some(false),
        _ => None,
    }
}

#[allow(unsafe_code)]
fn map(path: &Path) -> Result<Reader<Mmap>, MaxMindDbError> {
    // SAFETY: the file is replaced by a rename and never written in place, so the mapped inode does not change.
    unsafe { Reader::open_mmap(path) }
}

const _: () = {
    const fn shared<T: Send + Sync>() {}
    shared::<CountryDb>();
};

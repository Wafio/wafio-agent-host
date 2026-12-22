#![allow(
    unused_variables,
    dead_code,
    reason = "stub: remove with the first real body"
)]

use std::{net::IpAddr, path::Path, sync::Arc};

use maxminddb::Reader;
use thiserror::Error;

use crate::CountryCode;

#[derive(Debug, Error)]
pub enum GeoError {
    #[error("open the country database: {0}")]
    Open(#[source] maxminddb::MaxMindDbError),
    #[error("read the country database: {0}")]
    Read(#[source] maxminddb::MaxMindDbError),
}

#[derive(Clone)]
pub struct CountryDb {
    reader: Arc<Reader<Vec<u8>>>,
}

impl CountryDb {
    pub fn open(path: &Path) -> Result<Self, GeoError> {
        todo!()
    }

    pub fn country(&self, ip: IpAddr) -> Option<CountryCode> {
        todo!()
    }

    /// Visits the address and prefix length of each network of the wanted countries.
    pub fn for_each_network(
        &self,
        wanted: &[CountryCode],
        visit: &mut dyn FnMut(IpAddr, u8, CountryCode),
    ) -> Result<(), GeoError> {
        todo!()
    }
}

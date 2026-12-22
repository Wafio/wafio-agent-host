#![allow(
    unused_variables,
    dead_code,
    reason = "stub: remove with the first real body"
)]

use std::{net::IpAddr, path::Path, sync::Arc};

use maxminddb::{MaxMindDbError, Mmap, Reader};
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
    reader: Arc<Reader<Mmap>>,
}

impl CountryDb {
    /// Replace the file by a rename only, as the download does: a write in place changes the data under the reader, and
    /// a truncation ends the process.
    pub fn open(path: &Path) -> Result<Self, GeoError> {
        let reader = map(path).map_err(GeoError::Open)?;
        Ok(Self {
            reader: Arc::new(reader),
        })
    }

    pub fn country(&self, ip: IpAddr) -> Option<CountryCode> {
        todo!()
    }

    /// Visits the address and prefix length of each network of the wanted countries.
    ///
    /// A corrupt file can end the walk with [`MaxMindDbError::ResourceLimit`] after it visited some networks. That is a bad
    /// database like any other error here: keep the ranges in force and log it.
    pub fn for_each_network(
        &self,
        wanted: &[CountryCode],
        visit: &mut dyn FnMut(IpAddr, u8, CountryCode),
    ) -> Result<(), GeoError> {
        todo!()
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

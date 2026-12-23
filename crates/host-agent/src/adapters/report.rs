//! The host info and the state of the data files.

use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::MetadataExt,
    path::{self, Path, PathBuf},
};

use serde::Serialize;
use wafio_host_model::Timestamp;

#[derive(Default, Serialize)]
struct DataFile {
    exists: bool,
    size_bytes: u64,
    /// RFC 3339 to the second, empty without a file.
    modified_at: String,
    path: PathBuf,
}

/// Which data files the host has: the country database under `dir`, and each component with a configured path.
#[cfg_attr(not(test), expect(dead_code, reason = "no caller yet"))]
pub(super) fn security_data(dir: &Path, configured: &BTreeMap<String, PathBuf>) -> Vec<u8> {
    let mut paths = BTreeMap::from([("geoip-country", dir.join("geoip/country.mmdb"))]);
    for (component, path) in configured {
        // An empty configured path keeps the default.
        if !path.as_os_str().is_empty() {
            paths.insert(component, path.clone());
        }
    }
    let files: BTreeMap<&str, DataFile> = paths
        .into_iter()
        .map(|(component, path)| (component, data_file(path)))
        .collect();
    // A path that is not UTF-8 cannot go into JSON; the status is left out.
    serde_json::to_vec(&files).unwrap_or_default()
}

fn data_file(path: PathBuf) -> DataFile {
    let found = fs::metadata(&path).ok();
    let path = path::absolute(&path).unwrap_or(path);
    let Some(found) = found else {
        return DataFile {
            path,
            ..DataFile::default()
        };
    };
    let modified = Timestamp::from_unix_nanos(found.mtime().saturating_mul(1_000_000_000));
    DataFile {
        exists: true,
        size_bytes: found.len(),
        modified_at: modified.to_string(),
        path,
    }
}

#[cfg(test)]
mod tests;

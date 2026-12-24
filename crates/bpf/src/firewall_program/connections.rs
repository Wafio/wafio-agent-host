//! The table of tracked connections that stays pinned, so that the next start knows which ones were open.

use std::{fs, io, os::unix::fs::MetadataExt, path::Path};

use aya::maps::{Map, MapData};
use rustix::process::geteuid;

use crate::{
    BoxMap, MapError,
    abi::{ConnKey, ConnVal},
    loader::chain,
    map::hash,
    sys,
};

pub(crate) const CONNECTIONS: &str = "wafio_conntrack";

/// The table pinned in `pin_dir`, opened read only; `None` without one.
pub(super) fn earlier(pin_dir: &Path) -> Result<Option<BoxMap<ConnKey, ConnVal>>, MapError> {
    let path = pin_dir.join(CONNECTIONS);
    let owner = geteuid().as_raw();
    if !private(pin_dir, owner)? || !private(&path, owner)? {
        return Ok(None);
    }
    let unopened = |reason| MapError::Pinned(format!("open the earlier connections: {reason}"));
    let fd = sys::open_pinned_read_only(&path).map_err(|error| unopened(error.to_string()))?;
    let data = MapData::from_fd(fd).map_err(|error| unopened(chain(&error)))?;
    let other = || MapError::Pinned(format!("{} holds other entries", path.display()));
    let map = Map::from_map_data(data).map_err(|_| other())?;
    match hash(CONNECTIONS, map) {
        Ok(map) => Ok(Some(map)),
        Err(MapError::Layout { .. }) => Err(other()),
        Err(error) => Err(error),
    }
}

/// Whether `path` is there. Fails unless it is `owner`'s alone to write; a link, with its mode 0777, never is.
fn private(path: &Path, owner: u32) -> Result<bool, MapError> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(MapError::Pinned(format!("{}: {error}", path.display()))),
    };
    if metadata.uid() != owner || metadata.mode() & 0o022 != 0 {
        let path = path.display();
        return Err(MapError::Pinned(format!(
            "{path} is not private to the agent"
        )));
    }
    Ok(true)
}

/// Replaces what is pinned in `pin_dir` with `map`.
pub(super) fn pin(map: &MapData, pin_dir: &Path) -> Result<(), MapError> {
    let path = pin_dir.join(CONNECTIONS);
    match fs::remove_file(&path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => {
            return Err(MapError::Pinned(format!(
                "replace the earlier connections: {error}"
            )));
        }
        _ => {}
    }
    map.pin(&path).map_err(|error| {
        let reason = chain(&error);
        MapError::Pinned(format!("keep the connections for the next start: {reason}"))
    })
}

#[cfg(test)]
mod tests;

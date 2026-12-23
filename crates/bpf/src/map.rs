//! The map interface the agent writes to, and what its kernel implementations share.

mod adapt;
mod array;
mod hash;
mod take;
mod trie;

use std::{io, ops::ControlFlow};

use aya::maps::{self, MapData};
use rustix::io::Errno;

pub(crate) use adapt::{keys_only, refused};
pub(crate) use array::{array, per_cpu_array};
pub(crate) use hash::hash;
pub(crate) use take::Objects;
pub(crate) use trie::lpm;

use crate::MapError;

/// A BPF map, or its in-memory stand-in in tests.
pub trait Map<K, V>: Send {
    /// In an LPM trie this is the value of the longest prefix that covers the key.
    fn get(&self, key: &K) -> Result<Option<V>, MapError>;
    fn insert(&mut self, key: &K, value: &V) -> Result<(), MapError>;
    /// `false` when the key was there; its value stays. An LPM trie refuses the call.
    fn insert_new(&mut self, key: &K, value: &V) -> Result<bool, MapError>;
    /// `false` when the key was not there.
    fn remove(&mut self, key: &K) -> Result<bool, MapError>;
    /// The kernel may change the map during the walk, so an entry can be missed or seen twice.
    fn for_each(&self, visit: &mut dyn FnMut(&K, &V)) -> Result<(), MapError>;
    /// Ends the walk when `visit` breaks.
    fn walk_until(&self, visit: &mut dyn FnMut(&K, &V) -> ControlFlow<()>) -> Result<(), MapError> {
        let mut ended = false;
        self.for_each(&mut |key, value| {
            if !ended {
                ended = visit(key, value).is_break();
            }
        })
    }
    fn capacity(&self) -> u32;
}

pub type BoxMap<K, V> = Box<dyn Map<K, V>>;

/// The value of a per-CPU map: one entry for each possible CPU.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PerCpu<V>(pub Vec<V>);

/// The update flag that refuses to replace an entry.
const NO_EXIST: u64 = 1;

/// The handle inside a map of a type the agent uses.
pub(crate) fn map_data(map: &maps::Map) -> Option<&MapData> {
    use maps::Map;
    match map {
        Map::Array(data)
        | Map::HashMap(data)
        | Map::LpmTrie(data)
        | Map::LruHashMap(data)
        | Map::PerCpuArray(data)
        | Map::PerCpuHashMap(data)
        | Map::PerfEventArray(data)
        | Map::ProgramArray(data)
        | Map::RingBuf(data) => Some(data),
        _ => None,
    }
}

/// A full map says E2BIG, and an LPM trie ENOSPC.
fn kernel_error(error: maps::MapError) -> MapError {
    match error {
        maps::MapError::SyscallError(syscall) => {
            let errno = syscall.io_error.raw_os_error();
            let full = [Errno::TOOBIG, Errno::NOSPC];
            if full.iter().any(|full| errno == Some(full.raw_os_error())) {
                MapError::Full
            } else {
                MapError::Io(syscall.io_error)
            }
        }
        maps::MapError::OutOfBounds { .. } => MapError::Full,
        other => MapError::Io(io::Error::other(other)),
    }
}

fn refused_with(error: &maps::MapError, errno: Errno) -> bool {
    matches!(error, maps::MapError::SyscallError(syscall)
        if syscall.io_error.raw_os_error() == Some(errno.raw_os_error()))
}

/// The result of an insert that must not replace.
fn inserted(result: Result<(), maps::MapError>) -> Result<bool, MapError> {
    match result {
        Ok(()) => Ok(true),
        Err(error) if refused_with(&error, Errno::EXIST) => Ok(false),
        Err(error) => Err(kernel_error(error)),
    }
}

fn removed(result: Result<(), maps::MapError>) -> Result<bool, MapError> {
    match result {
        Ok(()) => Ok(true),
        Err(error) if refused_with(&error, Errno::NOENT) => Ok(false),
        Err(error) => Err(kernel_error(error)),
    }
}

fn found<V>(result: Result<V, maps::MapError>) -> Result<Option<V>, MapError> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(maps::MapError::KeyNotFound) => Ok(None),
        Err(error) => Err(kernel_error(error)),
    }
}

/// One syscall per key. A key removed under the walk makes the kernel start over, so the walk gives up after as
/// many keys as the map can hold.
fn walk_keys<K, V>(
    keys: impl Iterator<Item = Result<K, maps::MapError>>,
    capacity: u32,
    get: impl Fn(&K) -> Result<Option<V>, MapError>,
    visit: &mut dyn FnMut(&K, &V) -> ControlFlow<()>,
) -> Result<(), MapError> {
    for (seen, key) in keys.enumerate() {
        if seen >= capacity as usize {
            let reason = "the map changed too fast to walk";
            return Err(MapError::Io(io::Error::other(reason)));
        }
        let key = key.map_err(kernel_error)?;
        if let Some(value) = get(&key)?
            && visit(&key, &value).is_break()
        {
            break;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;

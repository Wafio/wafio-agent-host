//! Stand-ins: the keys of a map whose values nobody reads, and a map the loaded object cannot use.

use std::io;

use super::{BoxMap, Map};
use crate::MapError;

struct KeysOnly<K, V>(BoxMap<K, V>);

pub(crate) fn keys_only<K: 'static, V: 'static>(map: BoxMap<K, V>) -> BoxMap<K, ()> {
    Box::new(KeysOnly(map))
}

fn read_only() -> MapError {
    let reason = "only the BPF programs write this map";
    MapError::Io(io::Error::new(io::ErrorKind::Unsupported, reason))
}

impl<K, V> Map<K, ()> for KeysOnly<K, V> {
    fn get(&self, key: &K) -> Result<Option<()>, MapError> {
        Ok(self.0.get(key)?.map(|_| ()))
    }

    fn insert(&mut self, _: &K, (): &()) -> Result<(), MapError> {
        Err(read_only())
    }

    fn insert_new(&mut self, _: &K, (): &()) -> Result<bool, MapError> {
        Err(read_only())
    }

    fn remove(&mut self, key: &K) -> Result<bool, MapError> {
        self.0.remove(key)
    }

    fn for_each(&self, visit: &mut dyn FnMut(&K, &())) -> Result<(), MapError> {
        self.0.for_each(&mut |key, _| visit(key, &()))
    }

    fn capacity(&self) -> u32 {
        self.0.capacity()
    }
}

/// Holds nothing and takes nothing.
struct Refused {
    name: &'static str,
    reason: &'static str,
}

pub(crate) fn refused<K: 'static, V: 'static>(
    name: &'static str,
    reason: &'static str,
) -> BoxMap<K, V> {
    Box::new(Refused { name, reason })
}

impl Refused {
    fn error(&self) -> MapError {
        MapError::Layout {
            name: self.name,
            reason: self.reason.to_owned(),
        }
    }
}

impl<K, V> Map<K, V> for Refused {
    fn get(&self, _: &K) -> Result<Option<V>, MapError> {
        Ok(None)
    }

    fn insert(&mut self, _: &K, _: &V) -> Result<(), MapError> {
        Err(self.error())
    }

    fn insert_new(&mut self, _: &K, _: &V) -> Result<bool, MapError> {
        Err(self.error())
    }

    fn remove(&mut self, _: &K) -> Result<bool, MapError> {
        Ok(false)
    }

    fn for_each(&self, _: &mut dyn FnMut(&K, &V)) -> Result<(), MapError> {
        Ok(())
    }

    fn capacity(&self) -> u32 {
        0
    }
}

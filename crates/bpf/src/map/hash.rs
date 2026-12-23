//! Hash and LRU hash maps of the kernel.

use std::{
    ops::ControlFlow,
    os::fd::{AsFd, OwnedFd},
};

use aya::{
    Pod,
    maps::{HashMap, MapData},
};

use super::{BoxMap, Map, NO_EXIST, found, inserted, kernel_error, removed, take, walk_keys};
use crate::{
    MapError,
    batch::{self, Walk},
};

struct Hash<K: Pod, V: Pod> {
    map: HashMap<MapData, K, V>,
    /// A second handle on the map, for the batch walk.
    fd: OwnedFd,
    capacity: u32,
}

pub(crate) fn hash<K, V>(name: &'static str, map: aya::maps::Map) -> Result<BoxMap<K, V>, MapError>
where
    K: Pod + Send,
    V: Pod + Send,
{
    let data = take::data(name, &map)?;
    let capacity = data.info().map_err(kernel_error)?.max_entries();
    let fd = data.fd().as_fd().try_clone_to_owned()?;
    // Checks that the keys and values of the map are as large as `K` and `V`.
    let map = HashMap::try_from(map).map_err(|error| take::layout(name, &error))?;
    Ok(Box::new(Hash { map, fd, capacity }))
}

impl<K: Pod + Send, V: Pod + Send> Map<K, V> for Hash<K, V> {
    fn get(&self, key: &K) -> Result<Option<V>, MapError> {
        found(self.map.get(key, 0))
    }

    fn insert(&mut self, key: &K, value: &V) -> Result<(), MapError> {
        self.map.insert(key, value, 0).map_err(kernel_error)
    }

    fn insert_new(&mut self, key: &K, value: &V) -> Result<bool, MapError> {
        inserted(self.map.insert(key, value, NO_EXIST))
    }

    fn remove(&mut self, key: &K) -> Result<bool, MapError> {
        removed(self.map.remove(key))
    }

    fn for_each(&self, visit: &mut dyn FnMut(&K, &V)) -> Result<(), MapError> {
        self.walk_until(&mut |key, value| {
            visit(key, value);
            ControlFlow::Continue(())
        })
    }

    #[allow(unsafe_code)]
    fn walk_until(&self, visit: &mut dyn FnMut(&K, &V) -> ControlFlow<()>) -> Result<(), MapError> {
        // SAFETY: `fd` is the map `HashMap` checked to have keys and values as large as `K` and `V`.
        let walk = unsafe { batch::walk(self.fd.as_fd(), self.capacity, visit) }?;
        match walk {
            Walk::Done => Ok(()),
            Walk::Unsupported => {
                walk_keys(self.map.keys(), self.capacity, |key| self.get(key), visit)
            }
        }
    }

    fn capacity(&self) -> u32 {
        self.capacity
    }
}

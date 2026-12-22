//! In-memory [`Map`] for tests. Keys match exactly, also where the kernel map is an LPM trie.

use std::{
    collections::BTreeMap,
    io,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use crate::{Map, MapError};

/// Clones share the entries: a test keeps one and hands the other to the code under test.
pub struct FakeMap<K, V> {
    state: Arc<Mutex<State<K, V>>>,
    capacity: u32,
}

struct State<K, V> {
    entries: BTreeMap<K, V>,
    writes_left: Option<usize>,
}

impl<K, V> Clone for FakeMap<K, V> {
    fn clone(&self) -> Self {
        Self {
            state: Arc::clone(&self.state),
            capacity: self.capacity,
        }
    }
}

impl<K: Ord + Clone, V: Clone> FakeMap<K, V> {
    pub fn new(capacity: u32) -> Self {
        Self::with_entries(capacity, BTreeMap::new())
    }

    fn with_entries(capacity: u32, entries: BTreeMap<K, V>) -> Self {
        Self {
            state: Arc::new(Mutex::new(State {
                entries,
                writes_left: None,
            })),
            capacity,
        }
    }

    /// Lets `writes` more inserts and removes succeed; those after them fail.
    pub fn fail_after(&self, writes: usize) {
        self.state().writes_left = Some(writes);
    }

    pub fn heal(&self) {
        self.state().writes_left = None;
    }

    /// The entries in key order.
    pub fn entries(&self) -> Vec<(K, V)> {
        let state = self.state();
        state
            .entries
            .iter()
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect()
    }

    fn state(&self) -> MutexGuard<'_, State<K, V>> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl<V: Clone + Default> FakeMap<u32, V> {
    /// An array map: every index holds a value from the start.
    pub fn array(len: u32) -> Self {
        Self::with_entries(len, (0..len).map(|index| (index, V::default())).collect())
    }
}

impl<K, V> State<K, V> {
    fn count_write(&mut self) -> Result<(), MapError> {
        match &mut self.writes_left {
            Some(0) => Err(io::Error::other("write failed by the test").into()),
            Some(left) => {
                *left -= 1;
                Ok(())
            }
            None => Ok(()),
        }
    }
}

impl<K: Ord + Clone + Send, V: Clone + Send> Map<K, V> for FakeMap<K, V> {
    fn get(&self, key: &K) -> Result<Option<V>, MapError> {
        Ok(self.state().entries.get(key).cloned())
    }

    fn insert(&mut self, key: &K, value: &V) -> Result<(), MapError> {
        let mut state = self.state();
        state.count_write()?;
        if state.entries.len() >= self.capacity as usize && !state.entries.contains_key(key) {
            return Err(MapError::Full);
        }
        state.entries.insert(key.clone(), value.clone());
        Ok(())
    }

    fn remove(&mut self, key: &K) -> Result<bool, MapError> {
        let mut state = self.state();
        state.count_write()?;
        Ok(state.entries.remove(key).is_some())
    }

    fn for_each(&self, visit: &mut dyn FnMut(&K, &V)) -> Result<(), MapError> {
        for (key, value) in self.entries() {
            visit(&key, &value);
        }
        Ok(())
    }

    fn capacity(&self) -> u32 {
        self.capacity
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::BoxMap;

    #[test]
    fn behaves_like_a_hash_map_of_the_kernel() {
        let seen = FakeMap::new(2);
        let mut map: BoxMap<u32, u64> = Box::new(seen.clone());
        map.insert(&2, &20).unwrap();
        map.insert(&1, &10).unwrap();
        assert!(matches!(map.insert(&3, &30), Err(MapError::Full)));
        map.insert(&2, &21).unwrap();
        assert_eq!(map.get(&2).unwrap(), Some(21));
        assert!(map.remove(&1).unwrap());
        assert!(!map.remove(&1).unwrap());
        assert_eq!(seen.entries(), [(2, 21)]);
        assert_eq!(map.capacity(), 2);
    }

    #[test]
    fn a_walk_may_use_the_map() {
        let map = FakeMap::new(4);
        for key in 0..3u32 {
            map.clone().insert(&key, &key).unwrap();
        }
        let mut writer = map.clone();
        map.for_each(&mut |key, _| {
            writer.remove(key).unwrap();
        })
        .unwrap();
        assert!(map.entries().is_empty());
    }

    #[test]
    fn fails_after_the_given_number_of_writes() {
        let mut map = FakeMap::new(8);
        map.fail_after(1);
        map.insert(&1u32, &1u32).unwrap();
        assert!(matches!(map.insert(&2, &2), Err(MapError::Io(_))));
        assert!(map.remove(&1).is_err());
        assert_eq!(map.entries(), [(1, 1)]);
        map.heal();
        map.insert(&2, &2).unwrap();
    }

    #[test]
    fn an_array_holds_every_index_and_no_other() {
        let mut map = FakeMap::<u32, u64>::array(2);
        assert_eq!(map.get(&1).unwrap(), Some(0));
        map.insert(&1, &5).unwrap();
        assert!(matches!(map.insert(&2, &5), Err(MapError::Full)));
        assert_eq!(map.entries(), [(0, 0), (1, 5)]);
    }
}

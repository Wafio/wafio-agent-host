//! In-memory [`Map`] for tests, and the map sets built from it. Keys match exactly, also where the kernel map is an
//! LPM trie.

mod map_sets;

use std::{
    collections::BTreeMap,
    io,
    ops::ControlFlow,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use crate::{BoxMap, Map, MapError};

pub use map_sets::{firewall_maps, lsm_maps, trace_maps};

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

    /// This map for a field of a map set; the clone that stays with the test sees every write.
    pub fn boxed(&self) -> BoxMap<K, V>
    where
        K: Send + 'static,
        V: Send + 'static,
    {
        Box::new(self.clone())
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

    fn insert_new(&mut self, key: &K, value: &V) -> Result<bool, MapError> {
        if self.state().entries.contains_key(key) {
            return Ok(false);
        }
        self.insert(key, value).map(|()| true)
    }

    fn remove(&mut self, key: &K) -> Result<bool, MapError> {
        let mut state = self.state();
        state.count_write()?;
        Ok(state.entries.remove(key).is_some())
    }

    fn for_each(&self, visit: &mut dyn FnMut(&K, &V)) -> Result<(), MapError> {
        self.walk_until(&mut |key, value| {
            visit(key, value);
            ControlFlow::Continue(())
        })
    }

    fn walk_until(&self, visit: &mut dyn FnMut(&K, &V) -> ControlFlow<()>) -> Result<(), MapError> {
        for (key, value) in self.entries() {
            if visit(&key, &value).is_break() {
                break;
            }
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
    use crate::abi::GlobalConfig;

    #[test]
    fn behaves_like_a_hash_map_of_the_kernel() {
        let seen = FakeMap::new(2);
        let mut map: BoxMap<u32, u64> = seen.boxed();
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
    fn a_new_entry_never_replaces_one() {
        let mut map = FakeMap::new(2);
        assert!(map.insert_new(&1u32, &10u64).unwrap());
        assert!(!map.insert_new(&1, &11).unwrap());
        assert!(map.insert_new(&2, &20).unwrap());
        assert!(matches!(map.insert_new(&3, &30), Err(MapError::Full)));
        assert_eq!(map.entries(), [(1, 10), (2, 20)]);
    }

    #[test]
    fn a_map_set_holds_every_map() {
        let config = FakeMap::array(1);
        let mut maps = firewall_maps();
        maps.config = config.boxed();
        let trace = trace_maps();
        assert!(maps.allow4.is_some() && trace.enforce.deferred.is_some());
        assert_eq!(maps.jail.capacity(), 65_536);
        assert_eq!(lsm_maps().hooks.len(), 15);
        maps.config
            .insert(
                &0,
                &GlobalConfig {
                    enabled: 1,
                    ..GlobalConfig::default()
                },
            )
            .unwrap();
        assert_eq!(config.entries()[0].1.enabled, 1);
    }

    #[test]
    fn a_walk_ends_where_it_is_broken_off() {
        let mut map = FakeMap::new(4);
        for key in 0..3u32 {
            map.insert(&key, &key).unwrap();
        }
        let (mut early, mut all) = (0, 0);
        map.walk_until(&mut |_, _| {
            early += 1;
            ControlFlow::Break(())
        })
        .unwrap();
        map.walk_until(&mut |_, _| {
            all += 1;
            ControlFlow::Continue(())
        })
        .unwrap();
        assert_eq!((early, all), (1, 3));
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

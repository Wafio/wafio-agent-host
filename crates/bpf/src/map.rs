use crate::MapError;

/// A BPF map, or its in-memory stand-in in tests.
pub trait Map<K, V>: Send {
    /// In an LPM trie this is the value of the longest prefix that covers the key.
    fn get(&self, key: &K) -> Result<Option<V>, MapError>;
    fn insert(&mut self, key: &K, value: &V) -> Result<(), MapError>;
    /// `false` when the key was there; its value stays.
    fn insert_new(&mut self, key: &K, value: &V) -> Result<bool, MapError>;
    /// `false` when the key was not there.
    fn remove(&mut self, key: &K) -> Result<bool, MapError>;
    /// The kernel may change the map during the walk, so an entry can be missed or seen twice.
    fn for_each(&self, visit: &mut dyn FnMut(&K, &V)) -> Result<(), MapError>;
    fn capacity(&self) -> u32;
}

pub type BoxMap<K, V> = Box<dyn Map<K, V>>;

/// The value of a per-CPU map: one entry for each possible CPU.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PerCpu<V>(pub Vec<V>);

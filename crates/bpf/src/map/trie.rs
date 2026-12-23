//! LPM tries of the kernel: a key is a prefix length and the bytes it is taken from.

use std::ops::ControlFlow;

use aya::{
    Pod,
    maps::{
        MapData,
        lpm_trie::{Key, LpmTrie},
    },
};

use super::{BoxMap, Map, found, kernel_error, removed, take, walk_keys};
use crate::{
    MapError,
    abi::{LsmPathKey, Prefix4Key, Prefix6Key},
};

/// A C key of a trie, as aya takes it apart.
pub(crate) trait PrefixKey: Copy + Send + 'static {
    type Data: Pod + Send + AsRef<[u8]>;
    fn to_trie(&self) -> Key<Self::Data>;
    fn from_trie(key: &Key<Self::Data>) -> Self;
}

macro_rules! prefix_key {
    ($($name:ident { $data:ident: $ty:ty },)*) => {$(
        impl PrefixKey for $name {
            type Data = $ty;

            fn to_trie(&self) -> Key<$ty> {
                Key::new(self.prefixlen, self.$data)
            }

            fn from_trie(key: &Key<$ty>) -> Self {
                Self {
                    prefixlen: key.prefix_len(),
                    $data: key.data(),
                }
            }
        }
    )*};
}

prefix_key! {
    Prefix4Key { addr: [u8; 4] },
    Prefix6Key { addr: [u8; 16] },
    LsmPathKey { data: [u8; 256] },
}

struct Trie<K: PrefixKey, V: Pod> {
    map: LpmTrie<MapData, K::Data, V>,
    capacity: u32,
}

pub(crate) fn lpm<K: PrefixKey, V: Pod + Send>(
    name: &'static str,
    map: aya::maps::Map,
) -> Result<BoxMap<K, V>, MapError> {
    let data = take::data(name, &map)?;
    let capacity = data.info().map_err(kernel_error)?.max_entries();
    let map = LpmTrie::try_from(map).map_err(|error| take::layout(name, &error))?;
    Ok(Box::new(Trie { map, capacity }))
}

/// Whether two byte strings agree in their first `bits` bits, which is one entry to a trie.
pub(super) fn same_prefix(a: &[u8], b: &[u8], bits: u32) -> bool {
    let (whole, rest) = ((bits / 8) as usize, bits % 8);
    let (Some(head_a), Some(head_b)) = (a.get(..whole), b.get(..whole)) else {
        return false;
    };
    let tail = || match (a.get(whole), b.get(whole)) {
        (Some(a), Some(b)) => (a ^ b) >> (8 - rest) == 0,
        _ => false,
    };
    head_a == head_b && (rest == 0 || tail())
}

impl<K: PrefixKey, V: Pod + Send> Trie<K, V> {
    /// Whether the trie holds this very prefix; a lookup also answers with a shorter one.
    fn holds(&self, key: &K) -> Result<bool, MapError> {
        let wanted = key.to_trie();
        let bits = wanted.prefix_len();
        for stored in self.map.keys().take(self.capacity as usize) {
            let stored = stored.map_err(kernel_error)?;
            if stored.prefix_len() == bits
                && same_prefix(stored.data().as_ref(), wanted.data().as_ref(), bits)
            {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

impl<K: PrefixKey, V: Pod + Send> Map<K, V> for Trie<K, V> {
    fn get(&self, key: &K) -> Result<Option<V>, MapError> {
        found(self.map.get(&key.to_trie(), 0))
    }

    fn insert(&mut self, key: &K, value: &V) -> Result<(), MapError> {
        let inserted = self.map.insert(&key.to_trie(), value, 0);
        inserted.map_err(kernel_error)
    }

    /// Kernels before 6.13 ignore the no-replace flag on a trie, so the key is looked for first.
    fn insert_new(&mut self, key: &K, value: &V) -> Result<bool, MapError> {
        if self.get(key)?.is_some() && self.holds(key)? {
            return Ok(false);
        }
        self.insert(key, value).map(|()| true)
    }

    fn remove(&mut self, key: &K) -> Result<bool, MapError> {
        removed(self.map.remove(&key.to_trie()))
    }

    fn for_each(&self, visit: &mut dyn FnMut(&K, &V)) -> Result<(), MapError> {
        self.walk_until(&mut |key, value| {
            visit(key, value);
            ControlFlow::Continue(())
        })
    }

    fn walk_until(&self, visit: &mut dyn FnMut(&K, &V) -> ControlFlow<()>) -> Result<(), MapError> {
        let keys = self.map.keys();
        let keys = keys.map(|key| key.map(|key| K::from_trie(&key)));
        walk_keys(keys, self.capacity, |key| self.get(key), visit)
    }

    fn capacity(&self) -> u32 {
        self.capacity
    }
}

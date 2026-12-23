//! The IPv4 and IPv6 tries of one list, addressed by prefix.

use wafio_host_bpf::{
    Map, MapError,
    abi::{Prefix4Key, Prefix6Key},
};
use wafio_host_model::ip::IpPrefix;

use crate::keys::{TrieKey, prefix_of_v4, prefix_of_v6};

pub(crate) struct Tries<'a, V> {
    pub v4: &'a mut dyn Map<Prefix4Key, V>,
    pub v6: &'a mut dyn Map<Prefix6Key, V>,
}

impl<V> Tries<'_, V> {
    /// The value of the longest prefix that covers this one, which may be a shorter prefix.
    pub fn get(&self, prefix: IpPrefix) -> Result<Option<V>, MapError> {
        match TrieKey::from(prefix) {
            TrieKey::V4(key) => self.v4.get(&key),
            TrieKey::V6(key) => self.v6.get(&key),
        }
    }

    pub fn insert(&mut self, prefix: IpPrefix, value: &V) -> Result<(), MapError> {
        match TrieKey::from(prefix) {
            TrieKey::V4(key) => self.v4.insert(&key, value),
            TrieKey::V6(key) => self.v6.insert(&key, value),
        }
    }

    /// `false` when the prefix was not there.
    pub fn remove(&mut self, prefix: IpPrefix) -> Result<bool, MapError> {
        match TrieKey::from(prefix) {
            TrieKey::V4(key) => self.v4.remove(&key),
            TrieKey::V6(key) => self.v6.remove(&key),
        }
    }

    /// IPv4 first.
    pub fn walk(&self, visit: &mut dyn FnMut(IpPrefix, &V)) -> Result<(), MapError> {
        self.v4.for_each(&mut |key, value| {
            if let Some(prefix) = prefix_of_v4(key) {
                visit(prefix, value);
            }
        })?;
        self.v6.for_each(&mut |key, value| {
            if let Some(prefix) = prefix_of_v6(key) {
                visit(prefix, value);
            }
        })
    }

    pub fn capacity(&self, v6: bool) -> u32 {
        if v6 {
            self.v6.capacity()
        } else {
            self.v4.capacity()
        }
    }
}

//! Address prefixes in the one form the maps, the lists and the control plane agree on.

#![allow(
    unused_variables,
    dead_code,
    reason = "stub: remove with the first real body"
)]

use std::{fmt, net::IpAddr, str::FromStr};

use thiserror::Error;

/// A prefix without host bits. An IPv4-mapped IPv6 prefix of /96 or longer is held as IPv4.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IpPrefix {
    address: IpAddr,
    length: u8,
}

#[derive(Clone, Debug, PartialEq, Eq, Error)]
#[error("invalid IP list entry: {0}")]
pub struct PrefixError(pub String);

impl IpPrefix {
    /// Clears the host bits. `None` when `length` is too long for the address family.
    pub fn new(address: IpAddr, length: u8) -> Option<Self> {
        todo!()
    }

    pub fn address(&self) -> IpAddr {
        self.address
    }

    pub fn length(&self) -> u8 {
        self.length
    }

    pub fn is_single_address(&self) -> bool {
        todo!()
    }

    pub fn contains(&self, other: &Self) -> bool {
        todo!()
    }

    /// The prefixes that cover a list entry exactly: an address, a CIDR, or an IPv4 range `a-b`.
    pub fn cover(entry: &str) -> Result<Vec<Self>, PrefixError> {
        todo!()
    }

    /// The smallest set that covers the union, in address order, IPv4 first.
    pub fn merge(prefixes: Vec<Self>) -> Vec<Self> {
        todo!()
    }
}

/// An address or a CIDR; a range is not one prefix.
impl FromStr for IpPrefix {
    type Err = PrefixError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        todo!()
    }
}

/// The bare address for a /32 or /128, CIDR notation otherwise.
impl fmt::Display for IpPrefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        todo!()
    }
}

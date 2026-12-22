//! Address prefixes in the one form the maps, the lists and the control plane agree on.

use std::{
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    str::FromStr,
};

use thiserror::Error;

use crate::firewall::quoted;

/// Bits of `::ffff:0:0/96`, the block that maps IPv4 into IPv6.
const MAPPED_BITS: u8 = 96;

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
        // The dataplane keys IPv4 packets by their IPv4 address.
        let (address, length) = match address {
            IpAddr::V6(v6) if length >= MAPPED_BITS => match v6.to_ipv4_mapped() {
                Some(v4) => (IpAddr::V4(v4), length - MAPPED_BITS),
                None => (address, length),
            },
            _ => (address, length),
        };
        (length <= width(address)).then(|| Self {
            address: mask(address, length),
            length,
        })
    }

    fn host(address: IpAddr) -> Self {
        let address = address.to_canonical();
        Self {
            address,
            length: width(address),
        }
    }

    pub fn address(&self) -> IpAddr {
        self.address
    }

    pub fn length(&self) -> u8 {
        self.length
    }

    pub fn is_single_address(&self) -> bool {
        self.length == width(self.address)
    }

    pub fn contains(&self, other: &Self) -> bool {
        self.address.is_ipv4() == other.address.is_ipv4()
            && self.length <= other.length
            && mask(other.address, self.length) == self.address
    }

    /// The prefixes that cover a list entry exactly: an address, a CIDR, or an IPv4 range `a-b`.
    pub fn cover(entry: &str) -> Result<Vec<Self>, PrefixError> {
        let entry = entry.trim();
        if entry.is_empty() {
            return Err(PrefixError("empty entry".to_owned()));
        }
        match entry.split_once('-') {
            Some((first, last)) => range(entry, first, last),
            None => Ok(vec![address_or_cidr(entry)?]),
        }
    }

    /// The smallest set that covers the union, in address order, IPv4 first.
    pub fn merge(mut prefixes: Vec<Self>) -> Vec<Self> {
        prefixes.sort_unstable();
        let mut merged: Vec<Self> = Vec::with_capacity(prefixes.len());
        for prefix in prefixes {
            if merged.last().is_some_and(|last| last.contains(&prefix)) {
                continue;
            }
            merged.push(prefix);
            // Two halves become their parent, which may be the other half of the one before.
            while let [.., lower, upper] = merged[..]
                && let Some(parent) = parent(lower, upper)
            {
                merged.truncate(merged.len() - 2);
                merged.push(parent);
            }
        }
        merged
    }
}

/// An address or a CIDR; a range is not one prefix.
impl FromStr for IpPrefix {
    type Err = PrefixError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        address_or_cidr(text.trim())
    }
}

/// The bare address for a /32 or /128, CIDR notation otherwise.
impl fmt::Display for IpPrefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.address.fmt(f)?;
        if !self.is_single_address() {
            write!(f, "/{}", self.length)?;
        }
        Ok(())
    }
}

fn width(address: IpAddr) -> u8 {
    if address.is_ipv4() { 32 } else { 128 }
}

fn mask(address: IpAddr, length: u8) -> IpAddr {
    let host_bits = u32::from(width(address) - length);
    match address {
        IpAddr::V4(v4) => {
            let kept = u32::MAX.checked_shl(host_bits).unwrap_or(0);
            Ipv4Addr::from_bits(v4.to_bits() & kept).into()
        }
        IpAddr::V6(v6) => {
            let kept = u128::MAX.checked_shl(host_bits).unwrap_or(0);
            Ipv6Addr::from_bits(v6.to_bits() & kept).into()
        }
    }
}

/// The prefix whose two halves `lower` and `upper` are.
fn parent(lower: IpPrefix, upper: IpPrefix) -> Option<IpPrefix> {
    if lower.length != upper.length || lower == upper {
        return None;
    }
    let parent = IpPrefix::new(lower.address, lower.length.checked_sub(1)?)?;
    (parent.address == lower.address && parent.contains(&upper)).then_some(parent)
}

fn address_or_cidr(entry: &str) -> Result<IpPrefix, PrefixError> {
    let invalid = |what| PrefixError(format!("invalid {what} {}", quoted(entry)));
    match entry.split_once('/') {
        Some((address, length)) => address
            .parse()
            .ok()
            .zip(prefix_length(length))
            .and_then(|(address, length)| IpPrefix::new(address, length))
            .ok_or_else(|| invalid("CIDR")),
        None => entry
            .parse()
            .map(IpPrefix::host)
            .map_err(|_| invalid("address")),
    }
}

/// Digits without a sign or a leading zero.
fn prefix_length(text: &str) -> Option<u8> {
    let plain = text == "0" || !text.starts_with('0') && text.bytes().all(|b| b.is_ascii_digit());
    if plain { text.parse().ok() } else { None }
}

fn range(entry: &str, first: &str, last: &str) -> Result<Vec<IpPrefix>, PrefixError> {
    let side = |text: &str| {
        text.trim()
            .parse::<IpAddr>()
            .map(|address| address.to_canonical())
            .map_err(|_| PrefixError(format!("invalid range {}", quoted(entry))))
    };
    match (side(first)?, side(last)?) {
        (IpAddr::V4(first), IpAddr::V4(last)) if first <= last => Ok(ipv4_range(first, last)),
        _ => Err(PrefixError(format!(
            "unsupported or reversed range {} (IPv4 ranges only)",
            quoted(entry)
        ))),
    }
}

/// The smallest CIDR cover of `first..=last`, at most 62 prefixes.
fn ipv4_range(first: Ipv4Addr, last: Ipv4Addr) -> Vec<IpPrefix> {
    let end = u64::from(last.to_bits());
    let mut next = u64::from(first.to_bits());
    let mut cover = Vec::new();
    while next <= end {
        // The largest block that starts at `next` and does not pass `end`.
        let mut host_bits = next.trailing_zeros().min(32);
        while next + (1 << host_bits) - 1 > end {
            host_bits -= 1;
        }
        cover.push(IpPrefix {
            address: Ipv4Addr::from_bits(next as u32).into(),
            length: 32 - host_bits as u8,
        });
        next += 1 << host_bits;
    }
    cover
}

#[cfg(test)]
pub(crate) mod tests;

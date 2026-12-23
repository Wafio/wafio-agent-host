//! Loads the address ranges of the chosen countries, and looks up the countries of seen sources.

use std::{
    collections::HashSet,
    net::{IpAddr, Ipv4Addr},
};

use wafio_host_bpf::{
    FirewallMaps,
    abi::{ACTION_DROP, GeoVal, IpKey},
};
use wafio_host_geo::{CountryCode, CountryDb};
use wafio_host_model::ip::IpPrefix;

use crate::keys::country_key;

#[cfg(test)]
pub(crate) mod tests;

pub(crate) fn resolve(db: &CountryDb, codes: &[CountryCode]) -> Result<Vec<IpPrefix>, String> {
    let mut prefixes = Vec::new();
    db.for_each_network(codes, &mut |address, length, _| {
        prefixes.extend(IpPrefix::new(address, length));
    })
    .map_err(|error| error.to_string())?;
    Ok(prefixes)
}

/// Whether a source can be in a country database: not the host itself, a private network or a group.
pub(crate) fn is_public(address: IpAddr) -> bool {
    match address.to_canonical() {
        IpAddr::V4(v4) => !is_local_v4(v4),
        IpAddr::V6(v6) => {
            !(v6.is_loopback()
                || v6.is_unicast_link_local()
                || v6.is_multicast()
                || v6.is_unspecified())
        }
    }
}

fn is_local_v4(address: Ipv4Addr) -> bool {
    let [first, second, ..] = address.octets();
    // 100.64.0.0/10 is carrier-grade NAT.
    address.is_private()
        || address.is_loopback()
        || address.is_link_local()
        || address.is_multicast()
        || address.is_unspecified()
        || (first == 100 && second & 0xc0 == 64)
}

/// The sources looked up before, found or not.
#[derive(Default)]
pub(crate) struct Looked(HashSet<IpAddr>);

impl Looked {
    /// `false` when the address was looked up before. The kernel map evicts past `limit` entries, so an address held
    /// here could be gone from it; the set starts over when it gets that large, which also bounds it. 0 is no limit.
    pub fn reserve(&mut self, address: IpAddr, limit: usize) -> bool {
        if self.0.contains(&address) {
            return false;
        }
        if limit > 0 && self.0.len() >= limit {
            self.0.clear();
        }
        self.0.insert(address)
    }

    /// Asks for the address again the next time.
    pub fn forget(&mut self, address: IpAddr) {
        self.0.remove(&address);
    }
}

/// Puts the country of each new public source into the kernel map and returns how many it added.
pub(crate) fn enrich(
    maps: &mut FirewallMaps,
    looked: &mut Looked,
    db: &CountryDb,
    sources: impl Iterator<Item = IpAddr>,
) -> usize {
    let limit = maps.geoip.capacity() as usize;
    let mut added = 0;
    for source in sources.filter(|&source| is_public(source)) {
        if !looked.reserve(source, limit) {
            continue;
        }
        let Some(country) = db.country(source) else {
            continue;
        };
        let value = GeoVal {
            country_code: country_key(country),
            action: u8::try_from(ACTION_DROP).unwrap_or_default(),
            ..GeoVal::default()
        };
        match maps.geoip.insert(&IpKey::from(source), &value) {
            Ok(()) => added += 1,
            Err(error) => {
                tracing::debug!("geoip enricher: {source} not added: {error}");
                looked.forget(source);
            }
        }
    }
    added
}

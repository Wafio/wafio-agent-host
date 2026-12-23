//! The scope of a destination address, as `dest_scope` conditions name it.

use std::net::{IpAddr, Ipv4Addr};

pub(crate) const PUBLIC: &str = "public";
/// RFC 1918, unique local, carrier-grade NAT and link-local.
const PRIVATE: &str = "private";
const LOOPBACK: &str = "loopback";
/// Unspecified, multicast and broadcast.
const LOCAL: &str = "local";
/// No destination address, as for a Unix socket.
const NONE: &str = "none";
pub(crate) const SCOPES: [&str; 5] = [PUBLIC, PRIVATE, LOOPBACK, LOCAL, NONE];

pub(crate) fn dest_scope(address: Option<IpAddr>) -> &'static str {
    let Some(address) = address.map(|address| address.to_canonical()) else {
        return NONE;
    };
    if address.is_loopback() {
        LOOPBACK
    } else if address.is_unspecified() || address.is_multicast() || address == Ipv4Addr::BROADCAST {
        LOCAL
    } else if is_private(address) {
        PRIVATE
    } else {
        PUBLIC
    }
}

fn is_private(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => {
            let [first, second, ..] = address.octets();
            // 100.64.0.0/10
            address.is_private() || address.is_link_local() || (first == 100 && second & 0xc0 == 64)
        }
        IpAddr::V6(address) => address.is_unique_local() || address.is_unicast_link_local(),
    }
}

//! Turns addresses, prefixes and port rules into the keys of the maps.

use std::net::IpAddr;

use wafio_host_bpf::abi::{
    ALLOW_FLAG_ALL, AllowScope, FAMILY_ANY_IPV4, FAMILY_ANY_IPV6, IpKey, MAX_ALLOW_SCOPES,
    PORT_DIR_BOTH, PORT_DIR_EGRESS, PORT_DIR_INGRESS, PortPolicyKey, Prefix4Key, Prefix6Key,
};
use wafio_host_geo::CountryCode;
use wafio_host_model::{
    firewall::{PortScope, protocol_name, protocol_without_ports},
    ip::IpPrefix,
};

#[cfg(test)]
mod tests;

pub(crate) const PROTO_TCP: u8 = 6;
pub(crate) const PROTO_UDP: u8 = 17;

/// The key of a prefix in the trie of its family.
pub(crate) enum TrieKey {
    V4(Prefix4Key),
    V6(Prefix6Key),
}

impl From<IpPrefix> for TrieKey {
    fn from(prefix: IpPrefix) -> Self {
        let prefixlen = u32::from(prefix.length());
        match prefix.address() {
            IpAddr::V4(v4) => Self::V4(Prefix4Key {
                prefixlen,
                addr: v4.octets(),
            }),
            IpAddr::V6(v6) => Self::V6(Prefix6Key {
                prefixlen,
                addr: v6.octets(),
            }),
        }
    }
}

/// `None` for a key no writer of ours makes: a length past the address.
pub(crate) fn prefix_of_v4(key: &Prefix4Key) -> Option<IpPrefix> {
    IpPrefix::new(IpAddr::from(key.addr), u8::try_from(key.prefixlen).ok()?)
}

pub(crate) fn prefix_of_v6(key: &Prefix6Key) -> Option<IpPrefix> {
    IpPrefix::new(IpAddr::from(key.addr), u8::try_from(key.prefixlen).ok()?)
}

/// The egress hash holds single addresses and the two `/0` entries; other prefixes go to the tries.
pub(crate) fn egress_hash_key(prefix: IpPrefix) -> Option<IpKey> {
    if prefix.length() == 0 {
        let family = if prefix.address().is_ipv4() {
            FAMILY_ANY_IPV4
        } else {
            FAMILY_ANY_IPV6
        };
        return Some(IpKey {
            family,
            ..IpKey::default()
        });
    }
    prefix
        .is_single_address()
        .then(|| IpKey::from(prefix.address()))
}

pub(crate) fn egress_hash_prefix(key: &IpKey) -> Option<IpPrefix> {
    match key.family {
        FAMILY_ANY_IPV4 => IpPrefix::new(IpAddr::from([0; 4]), 0),
        FAMILY_ANY_IPV6 => IpPrefix::new(IpAddr::from([0; 16]), 0),
        _ => {
            let address = key.address()?;
            IpPrefix::new(address, if address.is_ipv4() { 32 } else { 128 })
        }
    }
}

pub(crate) fn country_key(code: CountryCode) -> u16 {
    let letters = code.as_str().as_bytes();
    let [high, low] = [0, 1].map(|at| letters.get(at).copied().unwrap_or_default());
    u16::from_be_bytes([high, low])
}

pub(crate) fn country_of_key(key: u16) -> Option<CountryCode> {
    CountryCode::new(key.to_be_bytes())
}

/// `flags`, `nscopes` and `scopes` of an allowlist value. `ports` are normalized, so at most 8.
pub(crate) fn scope_fields(ports: &[PortScope]) -> (u32, u32, [AllowScope; MAX_ALLOW_SCOPES]) {
    let mut scopes = [AllowScope::default(); MAX_ALLOW_SCOPES];
    let mut count = 0;
    for (slot, port) in scopes.iter_mut().zip(ports) {
        let proto = proto_number(&port.proto.to_ascii_lowercase());
        let end = |value: i64| u16::try_from(value).unwrap_or_default();
        *slot = AllowScope {
            lo: end(port.from),
            hi: end(port.to),
            proto,
            pad: 0,
        };
        count += 1;
    }
    let flags = if count == 0 { ALLOW_FLAG_ALL } else { 0 };
    (flags, count, scopes)
}

/// The scopes of a live allowlist value, empty for one that allows every port.
pub(crate) fn scopes_of(flags: u32, count: u32, scopes: &[AllowScope]) -> Vec<PortScope> {
    if flags & ALLOW_FLAG_ALL != 0 {
        return Vec::new();
    }
    let count = usize::try_from(count).unwrap_or(usize::MAX);
    let known: Vec<PortScope> = scopes
        .iter()
        .take(count)
        .filter(|scope| matches!(scope.proto, 0 | PROTO_TCP | PROTO_UDP))
        .map(|scope| PortScope {
            proto: proto_name(scope.proto).to_owned(),
            from: scope.lo.into(),
            to: scope.hi.into(),
        })
        .collect();
    if known.is_empty() {
        // A value that matches no packet must not read as one that allows every port.
        return vec![PortScope {
            proto: "none".to_owned(),
            from: 0,
            to: 0,
        }];
    }
    known
}

pub(crate) fn proto_number(name: &str) -> u8 {
    match name {
        "tcp" => PROTO_TCP,
        "udp" => PROTO_UDP,
        _ => 0,
    }
}

pub(crate) fn proto_name(number: u8) -> &'static str {
    match number {
        PROTO_TCP => "tcp",
        PROTO_UDP => "udp",
        _ => "any",
    }
}

/// The protocol of a port rule; with port 0 it is one without ports.
pub(crate) fn rule_proto_name(key: &PortPolicyKey) -> String {
    if key.port == 0 && key.proto != 0 {
        return protocol_name(key.proto);
    }
    proto_name(key.proto).to_owned()
}

pub(crate) fn direction_name(direction: u8) -> &'static str {
    match direction {
        PORT_DIR_EGRESS => "egress",
        PORT_DIR_BOTH => "both",
        _ => "ingress",
    }
}

/// An unknown protocol is `any` and an unknown direction `ingress`; callers check the rule first.
pub(crate) fn port_key(port: u16, proto: &str, direction: &str) -> PortPolicyKey {
    let direction = match direction {
        "egress" => PORT_DIR_EGRESS,
        "both" => PORT_DIR_BOTH,
        _ => PORT_DIR_INGRESS,
    };
    PortPolicyKey {
        port,
        proto: match protocol_without_ports(proto).filter(|_| port == 0) {
            Some(number) => number,
            None => proto_number(proto),
        },
        direction,
    }
}

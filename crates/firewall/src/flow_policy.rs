//! Whether the programs let the first packet of a connection pass, told from the loaded maps: `check_ip_lists`, the geo
//! check and the port policy of `wafio_xdp.c` for an inbound one, `check_egress_ip` and the port policy of `wafio_tc.c`
//! for an outbound one. A test run of the programs would count hits and feed the scan and flood detection.

use std::net::{IpAddr, Ipv4Addr};

use wafio_host_bpf::{
    FirewallMaps, Map,
    abi::{
        ACTION_DROP, ALLOW_FLAG_ALL, AllowVal, CONN_OUTBOUND, CONN_REPLY, CONN_VERIFIED, ConnKey,
        ConnVal, FAMILY_ANY_IPV4, FAMILY_ANY_IPV6, GEO_CIDR_ALLOWED, GEO_CIDR_BLOCKED,
        GEO_MODE_ALLOW, IpKey, PORT_DIR_BOTH, PORT_DIR_EGRESS, PORT_DIR_INGRESS, PortPolicyConfig,
        PortPolicyKey, Prefix4Key, Prefix6Key,
    },
};

use crate::{
    endpoints,
    geo_sync::read_record,
    keys::{PROTO_TCP, PROTO_UDP},
};

#[cfg(test)]
pub(crate) mod tests;

/// A time of last use that no uptime makes recent: the mark of an entry that no packet of the client made.
pub(crate) const NEVER_FRESH: u64 = u64::MAX;

/// The nested prefixes of one list the XDP lookup tries (`LIST_WALK_MAX`).
const LIST_WALK_MAX: usize = 4;

/// Whether the programs saw a client open the connection and the host accept it.
pub(crate) fn accepted(value: &ConnVal) -> bool {
    value.flags_seen & (CONN_VERIFIED | CONN_REPLY | CONN_OUTBOUND) == CONN_VERIFIED
        && value.last_seen_ns != NEVER_FRESH
}

/// The policy of one moment. Use it, and write what it admits, under the lock that keeps the maps as they are.
#[derive(Clone, Copy)]
pub(crate) struct FlowPolicy {
    now: u64,
    /// Switched off or monitor mode: nothing is dropped.
    open: bool,
    geo: bool,
    geo_allow: bool,
    /// Geo allow mode spares connections accepted before it; 0 on a table that is new since a start.
    since: u64,
    ports: PortPolicyConfig,
}

/// What a decision depends on: the remote address and the port the connection is opened to.
struct End {
    remote: IpAddr,
    port: u16,
    proto: u8,
}

impl FlowPolicy {
    /// `now` is the clock of the programs. `taken_over` says that the connection table holds what was there at a start.
    pub fn read(maps: &FirewallMaps, now: u64, taken_over: bool) -> Result<Self, String> {
        let config = maps.config.get(&0);
        let config = config.map_err(|error| format!("read the firewall config: {error}"))?;
        let config = config.unwrap_or_default();
        let ports = maps.port_policy_config.get(&0);
        let ports = ports.map_err(|error| format!("read the port policy config: {error}"))?;
        let ports = ports.unwrap_or_default();
        let record = read_record(maps).ok().flatten().unwrap_or_default();
        let geo_allow = record.mode == GEO_MODE_ALLOW;
        Ok(Self {
            now,
            open: config.enabled == 0 || config.mode == 1,
            geo: config.enable_geoblock != 0,
            geo_allow,
            since: if geo_allow && taken_over {
                record.allow_since_ns
            } else {
                0
            },
            ports,
        })
    }

    /// Whether the policy lets a connection with this key be opened.
    pub fn admits(&self, maps: &FirewallMaps, key: &ConnKey, outbound: bool) -> bool {
        if self.open {
            return true;
        }
        // An entry of no family matches no packet, so there is nothing to refuse.
        let Some(remote) = (if outbound { key.dst } else { key.src }).address() else {
            return true;
        };
        let end = End {
            remote,
            port: key.dst_port.get(),
            proto: key.proto,
        };
        if outbound {
            self.egress(maps, &end)
        } else {
            self.ingress(maps, &end)
        }
    }

    /// Whether only the country speaks against the client's connection and geo allow mode lets it go on: the firewall
    /// accepted it before the mode was set. XDP also looks at how long it was quiet.
    pub fn spares(&self, maps: &FirewallMaps, key: &ConnKey, value: &ConnVal) -> bool {
        let anywhere = Self {
            geo: false,
            ..*self
        };
        accepted(value) && value.first_seen_ns < self.since && anywhere.admits(maps, key, false)
    }

    fn live(&self, expires_ns: u64) -> bool {
        expires_ns == 0 || expires_ns > self.now
    }

    fn ingress(&self, maps: &FirewallMaps, end: &End) -> bool {
        self.listed(maps, end).unwrap_or_else(|| {
            self.country(maps, end)
                && self.port_rule(maps, end, PORT_DIR_INGRESS, self.ports.default_ingress)
        })
    }

    fn egress(&self, maps: &FirewallMaps, end: &End) -> bool {
        // DHCP requests pass by an exemption of their own.
        if end.proto == PROTO_UDP && matches!(end.port, 67 | 547) {
            return true;
        }
        let control_plane = end.proto == PROTO_TCP
            && maps.cp_endpoints.as_ref().is_some_and(|map| {
                let key = endpoints::key(&(end.remote, end.port).into());
                matches!(map.get(&key), Ok(Some(_)))
            });
        control_plane
            || !self.egress_blocked(maps, end.remote)
                && self.port_rule(maps, end, PORT_DIR_EGRESS, self.ports.default_egress)
    }

    /// `list_decision` over the allowlist, the blocklist and the jail: `Some(true)` passes, `Some(false)` drops.
    fn listed(&self, maps: &FirewallMaps, end: &End) -> Option<bool> {
        let remote = end.remote;
        let allow = walk(remote, |bits| {
            let value = longest(maps.allow4.as_deref(), maps.allow6.as_deref(), remote, bits)?;
            let decides = self.live(value.expires_ns) && covers(&value, end);
            Some((value.prefixlen, decides))
        });
        let block = walk(remote, |bits| {
            let value = longest(maps.block4.as_deref(), maps.block6.as_deref(), remote, bits)?;
            Some((value.prefixlen, self.live(value.expires_ns)))
        });
        let jailed = matches!(maps.jail.get(&IpKey::from(remote)), Ok(Some(value)) if self.live(value.expires_ns));
        // A prefix beats the two `/0` entries, an allow beats a block of the same kind.
        if allow.is_some_and(|length| length > 0) {
            Some(true)
        } else if block.is_some_and(|length| length > 0) || jailed {
            Some(false)
        } else if allow == Some(0) {
            Some(true)
        } else {
            (block == Some(0)).then_some(false)
        }
    }

    /// The geo check of both modes for a new connection.
    fn country(&self, maps: &FirewallMaps, end: &End) -> bool {
        if !self.geo {
            return true;
        }
        let remote = end.remote;
        let width = width(remote);
        let ranges = longest(
            Some(maps.geo_cidr4.as_ref()),
            Some(maps.geo_cidr6.as_ref()),
            remote,
            width,
        );
        let mark = ranges.unwrap_or_default();
        if !self.geo_allow {
            if mark == GEO_CIDR_BLOCKED {
                return false;
            }
            let of = maps.geoip.get(&IpKey::from(remote)).ok().flatten();
            let country = of.and_then(|of| maps.geo_blocked.get(&of.country_code).ok().flatten());
            return country.is_none_or(|country| country.blocked == 0);
        }
        if mark == GEO_CIDR_ALLOWED {
            true
        } else if !geo_exempt(remote) {
            false
        } else if end.proto == PROTO_TCP {
            true
        } else if remote == IpAddr::V4(Ipv4Addr::UNSPECIFIED) {
            end.port == 67 // a DHCP client
        } else {
            let local = longest(
                maps.geo_local4.as_deref(),
                maps.geo_local6.as_deref(),
                remote,
                width,
            );
            local.is_some()
        }
    }

    /// `match_port_rule` and the default of the direction.
    fn port_rule(&self, maps: &FirewallMaps, end: &End, direction: u8, deny: u32) -> bool {
        if self.ports.enabled == 0 {
            return true;
        }
        const ANY: u8 = 0;
        let rule = [
            (end.proto, direction),
            (end.proto, PORT_DIR_BOTH),
            (ANY, direction),
            (ANY, PORT_DIR_BOTH),
        ]
        .into_iter()
        .filter_map(|(proto, direction)| {
            let key = PortPolicyKey {
                port: end.port,
                proto,
                direction,
            };
            maps.port_policy.get(&key).ok().flatten()
        })
        .find(|rule| self.live(rule.expires_ns));
        match rule {
            Some(rule) => rule.action != ACTION_DROP,
            None => deny != ACTION_DROP,
        }
    }

    /// `check_egress_ip` for a packet that answers nothing.
    fn egress_blocked(&self, maps: &FirewallMaps, remote: IpAddr) -> bool {
        let family = if remote.is_ipv4() {
            FAMILY_ANY_IPV4
        } else {
            FAMILY_ANY_IPV6
        };
        let everyone = IpKey {
            family,
            ..IpKey::default()
        };
        let single = [IpKey::from(remote), everyone].into_iter().any(|key| {
            matches!(maps.egress_blocklist.get(&key), Ok(Some(value)) if self.live(value.expires_ns))
        });
        single
            || longest(
                maps.egress_subnet4.as_deref(),
                maps.egress_subnet6.as_deref(),
                remote,
                width(remote),
            )
            .is_some_and(|value| self.live(value.expires_ns))
    }
}

fn width(address: IpAddr) -> u32 {
    if address.is_ipv4() { 32 } else { 128 }
}

/// The value of the longest prefix of at most `bits` bits over the address. Objects without the trie hold nothing, and
/// neither does a lookup that fails.
fn longest<V>(
    v4: Option<&dyn Map<Prefix4Key, V>>,
    v6: Option<&dyn Map<Prefix6Key, V>>,
    address: IpAddr,
    bits: u32,
) -> Option<V> {
    match address {
        IpAddr::V4(address) => v4?.get(&Prefix4Key {
            prefixlen: bits,
            addr: address.octets(),
        }),
        IpAddr::V6(address) => v6?.get(&Prefix6Key {
            prefixlen: bits,
            addr: address.octets(),
        }),
    }
    .ok()
    .flatten()
}

/// `allow_walk` and `block_walk`: the length of the longest prefix whose entry decides. `read` gives the length of the
/// entry it finds within `bits` bits, and whether it decides.
fn walk(address: IpAddr, mut read: impl FnMut(u32) -> Option<(u32, bool)>) -> Option<u32> {
    let mut bits = width(address);
    for _ in 0..LIST_WALK_MAX {
        let (length, decides) = read(bits)?;
        if length > bits {
            return None;
        }
        if decides {
            return Some(length);
        }
        bits = length.checked_sub(1)?;
    }
    None
}

/// `allow_decides` without the expiry.
fn covers(value: &AllowVal, end: &End) -> bool {
    value.flags & ALLOW_FLAG_ALL != 0
        || value
            .scopes
            .iter()
            .take(value.nscopes as usize)
            .any(|scope| {
                (scope.proto == 0 || scope.proto == end.proto)
                    && scope.lo != 0
                    && (scope.lo..=scope.hi).contains(&end.port)
            })
}

/// `geo_exempt_v4` and `geo_exempt_v6`: a source no GeoIP data has.
fn geo_exempt(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => {
            let [first, second, ..] = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_multicast()
                || first == 0
                || first == 100 && second & 0xc0 == 64
        }
        IpAddr::V6(v6) => {
            v6.is_unique_local()
                || v6.is_loopback()
                || v6.is_unicast_link_local()
                || v6.is_multicast()
                || v6.is_unspecified()
        }
    }
}

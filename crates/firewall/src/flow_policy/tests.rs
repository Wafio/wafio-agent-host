use wafio_host_bpf::MapError;
use wafio_host_bpf::{
    BoxMap,
    abi::{
        AllowScope, Be16, BlockVal, CpEndpointKey, GeoConfig, GeoCountryVal, GeoVal, GlobalConfig,
        IpListVal, PortPolicyVal,
    },
    fake::firewall_maps,
};

use super::*;

mod kernel;

const NOW: u64 = 10_000_000_000_000;
const HOUR: u64 = 3_600_000_000_000;

/// The prefix a trie key stands for.
pub(crate) trait Prefix {
    fn parts(&self) -> (u32, u128);
}

impl Prefix for Prefix4Key {
    fn parts(&self) -> (u32, u128) {
        (
            self.prefixlen,
            u128::from(u32::from_be_bytes(self.addr)) << 96,
        )
    }
}

impl Prefix for Prefix6Key {
    fn parts(&self) -> (u32, u128) {
        (self.prefixlen, u128::from_be_bytes(self.addr))
    }
}

/// A trie that answers with the longest prefix, as the kernel's does and the fake one does not.
pub(crate) struct Lpm<K, V>(Vec<(K, V)>);

impl<K: Prefix + Clone + Send, V: Clone + Send> Map<K, V> for Lpm<K, V> {
    fn get(&self, key: &K) -> Result<Option<V>, MapError> {
        let (bits, address) = key.parts();
        let covers = |length: u32, prefix: u128| {
            length <= bits && (length == 0 || (address ^ prefix) >> (128 - length) == 0)
        };
        let found = self.0.iter().filter(|(entry, _)| {
            let (length, prefix) = entry.parts();
            covers(length, prefix)
        });
        Ok(found
            .max_by_key(|(entry, _)| entry.parts().0)
            .map(|(_, value)| value.clone()))
    }

    fn insert(&mut self, key: &K, value: &V) -> Result<(), MapError> {
        self.0.retain(|(entry, _)| entry.parts() != key.parts());
        self.0.push((key.clone(), value.clone()));
        Ok(())
    }

    fn insert_new(&mut self, _: &K, _: &V) -> Result<bool, MapError> {
        unreachable!("the flow policy only reads tries")
    }

    fn remove(&mut self, key: &K) -> Result<bool, MapError> {
        let before = self.0.len();
        self.0.retain(|(entry, _)| entry.parts() != key.parts());
        Ok(self.0.len() < before)
    }

    fn for_each(&self, visit: &mut dyn FnMut(&K, &V)) -> Result<(), MapError> {
        self.0.iter().for_each(|(key, value)| visit(key, value));
        Ok(())
    }

    fn capacity(&self) -> u32 {
        1024
    }
}

fn lpm<K: Prefix + Clone + Send + 'static, V: Clone + Send + 'static>() -> BoxMap<K, V> {
    Box::new(Lpm(Vec::new()))
}

/// Fake maps whose tries answer as the kernel's, with the firewall on and both directions denied by default.
fn deny_all() -> FirewallMaps {
    let mut maps = firewall_maps();
    (maps.allow4, maps.allow6) = (Some(lpm()), Some(lpm()));
    (maps.block4, maps.block6) = (Some(lpm()), Some(lpm()));
    (maps.geo_cidr4, maps.geo_cidr6) = (lpm(), lpm());
    (maps.geo_local4, maps.geo_local6) = (Some(lpm()), Some(lpm()));
    (maps.egress_subnet4, maps.egress_subnet6) = (Some(lpm()), Some(lpm()));
    switches(&mut maps, |config| config.enabled = 1);
    ports(&mut maps, ACTION_DROP, ACTION_DROP);
    maps
}

fn switches(maps: &mut FirewallMaps, change: impl FnOnce(&mut GlobalConfig)) {
    let mut config = maps.config.get(&0).unwrap().unwrap();
    change(&mut config);
    maps.config.insert(&0, &config).unwrap();
}

fn ports(maps: &mut FirewallMaps, default_ingress: u32, default_egress: u32) {
    let config = PortPolicyConfig {
        enabled: 1,
        default_ingress,
        default_egress,
        ..PortPolicyConfig::default()
    };
    maps.port_policy_config.insert(&0, &config).unwrap();
}

fn rule(
    maps: &mut FirewallMaps,
    port: u16,
    proto: u8,
    direction: u8,
    action: u32,
    expires_ns: u64,
) {
    let key = PortPolicyKey {
        port,
        proto,
        direction,
    };
    let value = PortPolicyVal {
        action,
        expires_ns,
        ..PortPolicyVal::default()
    };
    maps.port_policy.insert(&key, &value).unwrap();
}

fn address(text: &str) -> IpAddr {
    text.parse().unwrap()
}

/// A connection from `remote` to the port here, or from here to `remote`.
fn key(remote: &str, port: u16, proto: u8, outbound: bool) -> ConnKey {
    let here = if address(remote).is_ipv4() {
        "198.51.100.1"
    } else {
        "2001:db8::1"
    };
    let (src, dst) = if outbound {
        (here, remote)
    } else {
        (remote, here)
    };
    ConnKey {
        src: IpKey::from(address(src)),
        dst: IpKey::from(address(dst)),
        src_port: Be16::from(40000),
        dst_port: Be16::from(port),
        proto,
        ..ConnKey::default()
    }
}

fn policy(maps: &FirewallMaps) -> FlowPolicy {
    FlowPolicy::read(maps, NOW, true).unwrap()
}

fn inbound(maps: &FirewallMaps, remote: &str, port: u16) -> bool {
    policy(maps).admits(maps, &key(remote, port, PROTO_TCP, false), false)
}

fn outbound(maps: &FirewallMaps, remote: &str, port: u16, proto: u8) -> bool {
    policy(maps).admits(maps, &key(remote, port, proto, true), true)
}

fn prefix4(text: &str, prefixlen: u32) -> Prefix4Key {
    let IpAddr::V4(v4) = address(text) else {
        panic!("{text}");
    };
    Prefix4Key {
        prefixlen,
        addr: v4.octets(),
    }
}

fn prefix6(text: &str, prefixlen: u32) -> Prefix6Key {
    let IpAddr::V6(v6) = address(text) else {
        panic!("{text}");
    };
    Prefix6Key {
        prefixlen,
        addr: v6.octets(),
    }
}

fn allow(
    maps: &mut FirewallMaps,
    text: &str,
    prefixlen: u32,
    scopes: &[AllowScope],
    expires_ns: u64,
) {
    let mut value = AllowVal {
        prefixlen,
        expires_ns,
        ..AllowVal::default()
    };
    if scopes.is_empty() {
        value.flags = ALLOW_FLAG_ALL;
    }
    value.nscopes = scopes.len() as u32;
    value.scopes[..scopes.len()].copy_from_slice(scopes);
    let map = maps.allow4.as_mut().unwrap();
    map.insert(&prefix4(text, prefixlen), &value).unwrap();
}

fn block(maps: &mut FirewallMaps, text: &str, prefixlen: u32, expires_ns: u64) {
    let value = BlockVal {
        prefixlen,
        expires_ns,
        ..BlockVal::default()
    };
    let map = maps.block4.as_mut().unwrap();
    map.insert(&prefix4(text, prefixlen), &value).unwrap();
}

fn listed_value(expires_ns: u64) -> IpListVal {
    IpListVal {
        expires_ns,
        ..IpListVal::default()
    }
}

#[test]
fn a_firewall_that_is_off_or_only_monitors_admits_everything() {
    let mut maps = deny_all();
    assert!(!inbound(&maps, "203.0.113.9", 22));
    assert!(!outbound(&maps, "203.0.113.9", 443, PROTO_TCP));
    switches(&mut maps, |config| config.mode = 1);
    assert!(inbound(&maps, "203.0.113.9", 22));
    switches(&mut maps, |config| (config.mode, config.enabled) = (0, 0));
    assert!(outbound(&maps, "203.0.113.9", 443, PROTO_TCP));
}

#[test]
fn the_lists_decide_before_country_and_ports() {
    let mut maps = deny_all();
    allow(&mut maps, "203.0.113.0", 24, &[], 0);
    block(&mut maps, "0.0.0.0", 0, 0);
    assert!(
        inbound(&maps, "203.0.113.9", 22),
        "a prefix beats a /0 block"
    );
    assert!(!inbound(&maps, "198.51.7.7", 22));

    block(&mut maps, "203.0.113.9", 32, 0);
    assert!(inbound(&maps, "203.0.113.9", 22), "an allow beats a block");

    ports(&mut maps, 0, 0);
    let mut maps_of_blocks = deny_all();
    ports(&mut maps_of_blocks, 0, 0);
    block(&mut maps_of_blocks, "203.0.113.0", 24, NOW + HOUR);
    block(&mut maps_of_blocks, "198.51.7.0", 24, NOW);
    let jailed = IpKey::from(address("192.0.2.1"));
    maps_of_blocks
        .jail
        .insert(&jailed, &listed_value(0))
        .unwrap();
    assert!(!inbound(&maps_of_blocks, "203.0.113.9", 80));
    assert!(
        inbound(&maps_of_blocks, "198.51.7.7", 80),
        "the block ended"
    );
    assert!(!inbound(&maps_of_blocks, "192.0.2.1", 80));
    // An allow of /0 does not lift a block of a prefix, and beats a block of /0.
    allow(&mut maps_of_blocks, "0.0.0.0", 0, &[], 0);
    assert!(!inbound(&maps_of_blocks, "203.0.113.9", 80));
    assert!(inbound(&maps_of_blocks, "198.51.100.9", 80));
}

#[test]
fn a_prefix_that_does_not_decide_leaves_the_shorter_ones_to_the_walk() {
    let ssh = AllowScope {
        lo: 22,
        hi: 23,
        proto: PROTO_TCP,
        pad: 0,
    };
    let mut maps = deny_all();
    allow(&mut maps, "203.0.113.0", 24, &[], 0);
    allow(&mut maps, "203.0.113.9", 32, &[ssh], 0);
    assert!(inbound(&maps, "203.0.113.9", 22));
    assert!(inbound(&maps, "203.0.113.9", 80), "the /24 decides");

    let mut maps = deny_all();
    allow(&mut maps, "203.0.113.9", 32, &[ssh], 0);
    assert!(inbound(&maps, "203.0.113.9", 23));
    assert!(
        !inbound(&maps, "203.0.113.9", 80),
        "the scope says nothing of it"
    );
    assert!(!inbound(&maps, "203.0.113.10", 22));

    // The fifth nested prefix is past what the program tries.
    let mut maps = deny_all();
    allow(&mut maps, "203.0.0.0", 8, &[], 0);
    for length in [16, 24, 30, 32] {
        allow(&mut maps, "203.0.113.9", length, &[], NOW);
    }
    assert!(!inbound(&maps, "203.0.113.9", 80));
}

#[test]
fn the_port_rules_are_tried_from_the_narrowest_and_skip_those_that_ended() {
    let mut maps = deny_all();
    rule(&mut maps, 80, 0, PORT_DIR_BOTH, 0, 0);
    assert!(inbound(&maps, "203.0.113.9", 80));
    rule(&mut maps, 80, PROTO_TCP, PORT_DIR_INGRESS, ACTION_DROP, 0);
    assert!(!inbound(&maps, "203.0.113.9", 80));
    assert!(outbound(&maps, "203.0.113.9", 80, PROTO_TCP));
    rule(&mut maps, 80, PROTO_TCP, PORT_DIR_INGRESS, ACTION_DROP, NOW);
    assert!(inbound(&maps, "203.0.113.9", 80));
    assert!(!inbound(&maps, "203.0.113.9", 81));
    maps.port_policy_config
        .insert(&0, &PortPolicyConfig::default())
        .unwrap();
    assert!(inbound(&maps, "203.0.113.9", 81), "port policies are off");
}

#[test]
fn egress_lets_dhcp_and_the_control_plane_pass_and_drops_the_blocked() {
    let mut maps = deny_all();
    for port in [67, 547] {
        assert!(outbound(&maps, "203.0.113.9", port, PROTO_UDP));
        assert!(!outbound(&maps, "203.0.113.9", port, PROTO_TCP));
    }
    let control_plane = CpEndpointKey {
        ip: IpKey::from(address("203.0.113.9")),
        port: Be16::from(9443),
        proto: PROTO_TCP,
        ..CpEndpointKey::default()
    };
    let pinned = maps.cp_endpoints.as_mut().unwrap();
    pinned.insert(&control_plane, &1).unwrap();
    assert!(outbound(&maps, "203.0.113.9", 9443, PROTO_TCP));
    assert!(!outbound(&maps, "203.0.113.9", 9443, PROTO_UDP));
    assert!(!outbound(&maps, "203.0.113.10", 9443, PROTO_TCP));

    ports(&mut maps, ACTION_DROP, 0);
    let blocked = IpKey::from(address("192.0.2.1"));
    maps.egress_blocklist
        .insert(&blocked, &listed_value(0))
        .unwrap();
    let subnet = maps.egress_subnet6.as_mut().unwrap();
    subnet
        .insert(&prefix6("2001:db8:7::", 48), &listed_value(NOW + HOUR))
        .unwrap();
    assert!(outbound(&maps, "192.0.2.2", 443, PROTO_TCP));
    assert!(!outbound(&maps, "192.0.2.1", 443, PROTO_TCP));
    assert!(!outbound(&maps, "2001:db8:7::7", 443, PROTO_TCP));
    assert!(outbound(&maps, "2001:db8:8::7", 443, PROTO_TCP));

    let every_v4 = IpKey {
        family: FAMILY_ANY_IPV4,
        ..IpKey::default()
    };
    maps.egress_blocklist
        .insert(&every_v4, &listed_value(0))
        .unwrap();
    assert!(!outbound(&maps, "192.0.2.2", 443, PROTO_TCP));
    assert!(outbound(&maps, "2001:db8:8::7", 443, PROTO_TCP));
}

fn geo(maps: &mut FirewallMaps, mode: u32, allow_since_ns: u64) {
    switches(maps, |config| config.enable_geoblock = 1);
    ports(maps, 0, 0);
    let record = GeoConfig {
        mode,
        allow_since_ns,
        ..GeoConfig::default()
    };
    maps.geo_config
        .as_mut()
        .unwrap()
        .insert(&0, &record)
        .unwrap();
}

#[test]
fn block_mode_drops_the_ranges_and_countries_it_holds() {
    let mut maps = deny_all();
    geo(&mut maps, 0, 0);
    let range = prefix4("203.0.113.0", 24);
    maps.geo_cidr4.insert(&range, &GEO_CIDR_BLOCKED).unwrap();
    let of = GeoVal {
        country_code: 7,
        ..GeoVal::default()
    };
    maps.geoip
        .insert(&IpKey::from(address("192.0.2.1")), &of)
        .unwrap();
    assert!(!inbound(&maps, "203.0.113.9", 80));
    assert!(inbound(&maps, "192.0.2.1", 80), "no country is blocked yet");
    let country = GeoCountryVal {
        blocked: 1,
        ..GeoCountryVal::default()
    };
    maps.geo_blocked.insert(&7, &country).unwrap();
    assert!(!inbound(&maps, "192.0.2.1", 80));
    assert!(inbound(&maps, "192.0.2.2", 80));
    switches(&mut maps, |config| config.enable_geoblock = 0);
    assert!(inbound(&maps, "203.0.113.9", 80));
}

#[test]
fn allow_mode_drops_every_source_it_does_not_hold() {
    let mut maps = deny_all();
    geo(&mut maps, GEO_MODE_ALLOW, 0);
    let range = prefix4("203.0.113.0", 24);
    maps.geo_cidr4.insert(&range, &GEO_CIDR_ALLOWED).unwrap();
    let local = maps.geo_local4.as_mut().unwrap();
    local.insert(&prefix4("10.1.0.0", 16), &1).unwrap();
    let udp = |maps: &FirewallMaps, remote: &str, port| {
        policy(maps).admits(maps, &key(remote, port, PROTO_UDP, false), false)
    };
    assert!(inbound(&maps, "203.0.113.9", 80));
    assert!(!inbound(&maps, "192.0.2.1", 80));
    assert!(!inbound(&maps, "2001:db8::9", 80));
    // No GeoIP data holds these, so TCP passes and UDP only from the subnets of the interface.
    for exempt in [
        "10.9.9.9",
        "100.64.1.1",
        "169.254.9.9",
        "0.1.2.3",
        "fd00::3",
        "fe80::9",
    ] {
        assert!(inbound(&maps, exempt, 80), "{exempt}");
    }
    assert!(!inbound(&maps, "100.128.0.1", 80));
    assert!(udp(&maps, "10.1.2.3", 53));
    assert!(!udp(&maps, "10.9.9.9", 53));
    assert!(udp(&maps, "0.0.0.0", 67));
    assert!(!udp(&maps, "0.0.0.0", 68));
}

#[test]
fn allow_mode_spares_only_what_the_firewall_accepted_before_it() {
    let mut maps = deny_all();
    geo(&mut maps, GEO_MODE_ALLOW, NOW - HOUR);
    let connection = key("192.0.2.1", 443, PROTO_TCP, false);
    let before = ConnVal {
        first_seen_ns: NOW - HOUR - 1,
        flags_seen: CONN_VERIFIED,
        ..ConnVal::default()
    };
    let spares =
        |maps: &FirewallMaps, value: &ConnVal| policy(maps).spares(maps, &connection, value);
    assert!(spares(&maps, &before));
    for not_spared in [
        ConnVal {
            first_seen_ns: NOW - HOUR,
            ..before
        },
        ConnVal {
            flags_seen: CONN_VERIFIED | CONN_REPLY,
            ..before
        },
        ConnVal {
            last_seen_ns: NEVER_FRESH,
            ..before
        },
    ] {
        assert!(!spares(&maps, &not_spared), "{not_spared:?}");
    }
    // A table that is new since the start holds nothing from before the mode.
    let new_table = FlowPolicy::read(&maps, NOW, false).unwrap();
    assert!(!new_table.spares(&maps, &connection, &before));
    // Something else than the country speaks against it.
    ports(&mut maps, ACTION_DROP, 0);
    assert!(!spares(&maps, &before));
}

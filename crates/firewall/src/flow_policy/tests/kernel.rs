//! The flow policy against the programs themselves, in the lab VM.

use std::{collections::HashMap, net::IpAddr, path::Path};

use wafio_host_bpf::{
    Map,
    abi::{
        AllowScope, AllowVal, Be16, BlockVal, CpEndpointKey, GeoConfig, GeoCountryVal, GeoVal,
        GlobalConfig, IpListVal, PortPolicyVal,
    },
};
use wafio_host_model::ip::IpPrefix;

use super::super::*;
use crate::{
    clock::Now,
    test_support::{lab_programs, passes},
};

const ADDRESSES: [&str; 16] = [
    "198.51.100.10",
    "198.51.100.77",
    "198.51.7.7",
    "203.0.113.9",
    "10.1.2.3",
    "100.64.1.1",
    "169.254.9.9",
    "0.0.0.0",
    "224.0.0.5",
    "2001:db8::10",
    "2001:db8::77",
    "2001:db8:7::7",
    "2620:fe::9",
    "fd00::3",
    "fe80::9",
    "ff02::5",
];
const PORTS: [u16; 5] = [22, 53, 80, 443, 8080];
const COUNTRY: u16 = 0x5858;

/// SplitMix64: the same policies on every run.
struct Random(u64);

impl Random {
    fn below(&mut self, bound: u64) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut value = self.0;
        value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        (value ^ (value >> 31)) % bound
    }

    fn one_in(&mut self, bound: u64) -> bool {
        self.below(bound) == 0
    }

    fn pick<T: Copy>(&mut self, from: &[T]) -> T {
        from[self.below(from.len() as u64) as usize]
    }

    fn address(&mut self, v6: bool) -> IpAddr {
        let all = ADDRESSES.map(|text| text.parse::<IpAddr>().unwrap());
        let family: Vec<IpAddr> = all.into_iter().filter(|ip| ip.is_ipv6() == v6).collect();
        self.pick(&family)
    }

    fn prefix(&mut self, v6: bool) -> IpPrefix {
        let address = self.address(v6);
        let bits = if v6 {
            self.pick(&[0, 10, 16, 32, 48, 64, 112, 120, 128])
        } else {
            self.pick(&[0, 8, 14, 16, 22, 24, 28, 30, 32])
        };
        IpPrefix::new(address, bits).unwrap()
    }

    /// Ended, live for an hour, or permanent.
    fn expiry(&mut self) -> u64 {
        let now = Now::read().ktime;
        match self.below(4) {
            0 => now - 1_000_000_000,
            1 => now + 3_600_000_000_000,
            _ => 0,
        }
    }
}

fn clear<K: Copy, V>(map: &mut dyn Map<K, V>) {
    let mut keys = Vec::new();
    map.for_each(&mut |key, _| keys.push(*key)).unwrap();
    for key in keys {
        map.remove(&key).unwrap();
    }
}

fn clear_all(maps: &mut FirewallMaps) {
    clear(maps.allow4.as_deref_mut().unwrap());
    clear(maps.allow6.as_deref_mut().unwrap());
    clear(maps.block4.as_deref_mut().unwrap());
    clear(maps.block6.as_deref_mut().unwrap());
    clear(maps.geo_cidr4.as_mut());
    clear(maps.geo_cidr6.as_mut());
    clear(maps.geo_local4.as_deref_mut().unwrap());
    clear(maps.geo_local6.as_deref_mut().unwrap());
    clear(maps.egress_subnet4.as_deref_mut().unwrap());
    clear(maps.egress_subnet6.as_deref_mut().unwrap());
    clear(maps.jail.as_mut());
    clear(maps.geoip.as_mut());
    clear(maps.egress_blocklist.as_mut());
    clear(maps.cp_endpoints.as_deref_mut().unwrap());
    clear(maps.port_policy.as_mut());
}

fn put<V>(
    v4: &mut dyn Map<Prefix4Key, V>,
    v6: &mut dyn Map<Prefix6Key, V>,
    prefix: IpPrefix,
    value: &V,
) {
    let prefixlen = u32::from(prefix.length());
    match prefix.address() {
        IpAddr::V4(address) => {
            let addr = address.octets();
            v4.insert(&Prefix4Key { prefixlen, addr }, value).unwrap();
        }
        IpAddr::V6(address) => {
            let addr = address.octets();
            v6.insert(&Prefix6Key { prefixlen, addr }, value).unwrap();
        }
    }
}

fn random_switches(maps: &mut FirewallMaps, random: &mut Random) {
    let config = GlobalConfig {
        enabled: u32::from(!random.one_in(20)),
        mode: u32::from(random.one_in(20)),
        enable_conntrack: 1,
        enable_geoblock: random.below(2) as u32,
        ..GlobalConfig::default()
    };
    maps.config.insert(&0, &config).unwrap();
    let ports = PortPolicyConfig {
        enabled: random.below(4).min(1) as u32,
        default_ingress: random.below(2) as u32,
        default_egress: random.below(2) as u32,
        ..PortPolicyConfig::default()
    };
    maps.port_policy_config.insert(&0, &ports).unwrap();
    let geo = GeoConfig {
        mode: random.below(2) as u32,
        allow_since_ns: Now::read().ktime,
        ..GeoConfig::default()
    };
    maps.geo_config.as_mut().unwrap().insert(&0, &geo).unwrap();
    let country = GeoCountryVal {
        blocked: random.below(2) as u8,
        ..GeoCountryVal::default()
    };
    maps.geo_blocked.insert(&COUNTRY, &country).unwrap();
}

fn random_entries(maps: &mut FirewallMaps, random: &mut Random) {
    for _ in 0..random.below(8) {
        let key = PortPolicyKey {
            port: random.pick(&PORTS),
            proto: random.pick(&[0, PROTO_TCP, PROTO_UDP]),
            direction: random.below(3) as u8,
        };
        let value = PortPolicyVal {
            action: random.below(3) as u32,
            expires_ns: random.expiry(),
            ..PortPolicyVal::default()
        };
        maps.port_policy.insert(&key, &value).unwrap();
    }
    for v6 in [false, true] {
        random_lists(maps, random, v6);
        random_geo_and_egress(maps, random, v6);
    }
}

fn random_lists(maps: &mut FirewallMaps, random: &mut Random, v6: bool) {
    for _ in 0..random.below(5) {
        let prefix = random.prefix(v6);
        let mut value = AllowVal {
            expires_ns: random.expiry(),
            prefixlen: u32::from(prefix.length()),
            flags: ALLOW_FLAG_ALL,
            ..AllowVal::default()
        };
        if prefix.length() > 0 && random.one_in(2) {
            (value.flags, value.nscopes) = (0, 2);
            let lo = random.pick(&PORTS);
            value.scopes[0] = AllowScope {
                lo,
                hi: lo + random.below(40) as u16,
                proto: random.pick(&[PROTO_TCP, PROTO_UDP]),
                pad: 0,
            };
            let lo = random.pick(&PORTS);
            value.scopes[1] = AllowScope {
                lo,
                hi: random.pick(&PORTS),
                ..AllowScope::default()
            };
        }
        let (v4, v6) = (maps.allow4.as_deref_mut(), maps.allow6.as_deref_mut());
        put(v4.unwrap(), v6.unwrap(), prefix, &value);
    }
    for _ in 0..random.below(5) {
        let prefix = random.prefix(v6);
        let value = BlockVal {
            expires_ns: random.expiry(),
            prefixlen: u32::from(prefix.length()),
            ..BlockVal::default()
        };
        let (v4, v6) = (maps.block4.as_deref_mut(), maps.block6.as_deref_mut());
        put(v4.unwrap(), v6.unwrap(), prefix, &value);
    }
}

fn listed(random: &mut Random) -> IpListVal {
    IpListVal {
        expires_ns: random.expiry(),
        ..IpListVal::default()
    }
}

fn random_geo_and_egress(maps: &mut FirewallMaps, random: &mut Random, v6: bool) {
    for _ in 0..random.below(4) {
        let (prefix, mark) = (random.prefix(v6), 1 + random.below(2) as u8);
        put(
            maps.geo_cidr4.as_mut(),
            maps.geo_cidr6.as_mut(),
            prefix,
            &mark,
        );
    }
    if random.one_in(2) {
        let prefix = random.prefix(v6);
        let (v4, v6) = (
            maps.geo_local4.as_deref_mut(),
            maps.geo_local6.as_deref_mut(),
        );
        put(v4.unwrap(), v6.unwrap(), prefix, &1);
    }
    if random.one_in(3) {
        let key = IpKey::from(random.address(v6));
        let value = listed(random);
        maps.jail.insert(&key, &value).unwrap();
    }
    if random.one_in(3) {
        let value = GeoVal {
            country_code: COUNTRY,
            ..GeoVal::default()
        };
        let key = IpKey::from(random.address(v6));
        maps.geoip.insert(&key, &value).unwrap();
    }
    if random.one_in(3) {
        let key = IpKey::from(random.address(v6));
        let value = listed(random);
        maps.egress_blocklist.insert(&key, &value).unwrap();
    }
    if random.one_in(5) {
        let key = IpKey {
            family: if v6 { FAMILY_ANY_IPV6 } else { FAMILY_ANY_IPV4 },
            ..IpKey::default()
        };
        let value = listed(random);
        maps.egress_blocklist.insert(&key, &value).unwrap();
    }
    for _ in 0..random.below(3) {
        let (prefix, value) = (random.prefix(v6), listed(random));
        let (v4, v6) = (
            maps.egress_subnet4.as_deref_mut(),
            maps.egress_subnet6.as_deref_mut(),
        );
        put(v4.unwrap(), v6.unwrap(), prefix, &value);
    }
    if random.one_in(3) {
        let key = CpEndpointKey {
            ip: IpKey::from(random.address(v6)),
            port: Be16::from(random.pick(&PORTS)),
            proto: PROTO_TCP,
            ..CpEndpointKey::default()
        };
        let pinned = maps.cp_endpoints.as_mut().unwrap();
        pinned.insert(&key, &1).unwrap();
    }
}

/// The policy and the programs decide alike about the first packet of a connection, for policies, addresses and ports
/// drawn at random.
#[test]
fn the_flow_policy_decides_as_the_programs_do() {
    let pins = Path::new("/sys/fs/bpf/wafio-flow-policy");
    let Some((program, mut maps)) = lab_programs(pins) else {
        return;
    };
    let mut random = Random(20);
    let mut seen: HashMap<(u8, bool), [usize; 2]> = HashMap::new();
    for round in 0..400_u16 {
        clear_all(&mut maps);
        random_switches(&mut maps, &mut random);
        random_entries(&mut maps, &mut random);
        let policy = FlowPolicy::read(&maps, Now::read().ktime, false).unwrap();
        for probe in 0..60_u16 {
            let v6 = random.one_in(2);
            let far = random.address(v6);
            let port = random.pick(&PORTS);
            let proto = random.pick(&[PROTO_TCP, PROTO_UDP]);
            let outbound = random.one_in(2);
            let near: IpAddr = if v6 { "2001:db8:ffff::1" } else { "192.0.2.10" }
                .parse()
                .unwrap();
            let source_port = 20000 + round * 60 + probe;
            let (src, dst) = if outbound { (near, far) } else { (far, near) };
            let key = ConnKey {
                src: IpKey::from(src),
                dst: IpKey::from(dst),
                src_port: Be16::from(source_port),
                dst_port: Be16::from(port),
                proto,
                ..ConnKey::default()
            };
            let by_program = passes(
                &program,
                outbound,
                (src, source_port),
                (dst, port),
                (proto, 0x02),
            );
            maps.conntrack.remove(&key).unwrap();
            assert_eq!(
                policy.admits(&maps, &key, outbound),
                by_program,
                "round {round}: {far} protocol {proto} port {port} outbound {outbound}"
            );
            seen.entry((proto, outbound)).or_default()[usize::from(by_program)] += 1;
        }
    }
    for (kind, [dropped, passed]) in seen {
        assert!(
            dropped >= 1000 && passed >= 1000,
            "{kind:?}: {passed} passed and {dropped} dropped, too few to compare"
        );
    }
    program.detach().unwrap();
}

//! Keys and values of the XDP and TC objects (`wafio_common.h`, `wafio_xdp.c`, `wafio_tc.c`).

use std::net::IpAddr;

use super::{c_structs, read_prefix};

pub const FAMILY_IPV4: u8 = 2;
pub const FAMILY_IPV6: u8 = 10;
/// `AllowVal::flags`: the prefix is allowed on every port.
pub const ALLOW_FLAG_ALL: u32 = 1;
pub const MAX_ALLOW_SCOPES: usize = 8;
pub const MAX_SCAN_PORTS: usize = 32;

/// A port in network byte order.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Be16([u8; 2]);

impl From<u16> for Be16 {
    fn from(host_order: u16) -> Self {
        Self(host_order.to_be_bytes())
    }
}

impl Be16 {
    pub fn get(self) -> u16 {
        u16::from_be_bytes(self.0)
    }
}

c_structs! {
    struct IpKey: 20 {
        family: u8,
        pad: [u8; 3],
        addr: [u8; 16],
    }

    struct ConnKey: 48 {
        src: IpKey,
        dst: IpKey,
        src_port: Be16,
        dst_port: Be16,
        proto: u8,
        pad: [u8; 3],
    }

    struct CpEndpointKey: 24 {
        ip: IpKey,
        port: Be16,
        proto: u8,
        pad: u8,
    }

    /// One record of the perf buffers.
    struct PerfEventData: 64 {
        timestamp_ns: u64,
        src_ip: IpKey,
        dst_ip: IpKey,
        src_port: Be16,
        dst_port: Be16,
        proto: u8,
        action: u8,
        reason: u8,
        tcp_flags: u8,
        pkt_len: u32,
        rule_id: u32,
    }

    /// LPM key of an IPv4 prefix; the address is in network byte order.
    struct Prefix4Key: 8 {
        prefixlen: u32,
        addr: [u8; 4],
    }

    struct Prefix6Key: 20 {
        prefixlen: u32,
        addr: [u8; 16],
    }

    struct AllowScope: 6 {
        lo: u16,
        hi: u16,
        proto: u8,
        pad: u8,
    }

    struct AllowVal: 88 {
        added_ns: u64,
        expires_ns: u64,
        hit_count: u64,
        flags: u32,
        nscopes: u32,
        prefixlen: u32,
        scopes: [AllowScope; MAX_ALLOW_SCOPES],
        pad: u32,
    }

    struct BlockVal: 40 {
        added_ns: u64,
        expires_ns: u64,
        hit_count: u64,
        flags: u32,
        nscopes: u32,
        prefixlen: u32,
        pad: u32,
    }

    /// Value of the jail, the egress blocklist and the egress prefixes.
    struct IpListVal: 24 {
        added_ns: u64,
        expires_ns: u64,
        rule_type: u32,
        hit_count: u32,
    }

    struct GlobalConfig: 36 {
        enabled: u32,
        mode: u32,
        log_allowed: u32,
        log_blocked: u32,
        enable_conntrack: u32,
        enable_synflood: u32,
        enable_ratelimit: u32,
        enable_geoblock: u32,
        max_payload_bytes: u32,
    }

    struct RateConfig: 40 {
        window_ns: u64,
        max_pps: u32,
        max_bps: u32,
        max_syn_pps: u32,
        burst_pps: u32,
        burst_syn: u32,
        action: u32,
        syn_pressure_pps: u32,
        pad: u32,
    }

    struct RateState: 40 {
        window_start_ns: u64,
        pkt_count: u64,
        byte_count: u64,
        syn_count: u32,
        action: u32,
        lock: u32,
        pad: u32,
    }

    struct SynState: 48 {
        window_start_ns: u64,
        syn_count: u64,
        synack_count: u64,
        ack_count: u64,
        drop_count: u64,
        lock: u32,
        pad: u32,
    }

    struct ConnVal: 40 {
        first_seen_ns: u64,
        last_seen_ns: u64,
        packets: u64,
        bytes: u64,
        tcp_state: u32,
        flags_seen: u32,
    }

    struct MetricsVal: 160 {
        rx_packets: u64,
        rx_bytes: u64,
        tx_packets: u64,
        tx_bytes: u64,
        dropped_packets: u64,
        dropped_bytes: u64,
        ratelimited_packets: u64,
        synflood_drops: u64,
        blocklist_drops: u64,
        allowlist_passes: u64,
        geoblock_drops: u64,
        conntrack_entries: u64,
        port_scan_drops: u64,
        port_policy_drops: u64,
        egress_ip_drops: u64,
        would_drop_packets: u64,
        would_drop_bytes: u64,
        state_table_full: u64,
        packet_parse_failures: u64,
        syn_pressure_drops: u64,
    }

    struct GeoVal: 4 {
        country_code: u16,
        action: u8,
        pad: u8,
    }

    struct GeoCountryVal: 4 {
        blocked: u8,
        pad: [u8; 3],
    }

    struct GeoConfig: 16 {
        mode: u32,
        pad: u32,
        allow_since_ns: u64,
    }

    struct PortPolicyKey: 4 {
        port: u16,
        proto: u8,
        direction: u8,
    }

    struct PortPolicyVal: 32 {
        action: u32,
        pad: u32,
        hit_count: u64,
        added_ns: u64,
        expires_ns: u64,
    }

    struct PortPolicyConfig: 16 {
        enabled: u32,
        default_ingress: u32,
        default_egress: u32,
        pad: u32,
    }

    struct PortScanConfig: 16 {
        window_ns: u64,
        max_unique_ports: u32,
        action: u32,
    }

    struct PortScanState: 88 {
        window_start_ns: u64,
        unique_ports: u32,
        drop_count: u32,
        lock: u32,
        ports: [u16; MAX_SCAN_PORTS],
        pad: u32,
    }

    struct BandwidthState: 40 {
        window_start_ns: u64,
        ingress_bytes: u64,
        egress_bytes: u64,
        ingress_packets: u64,
        egress_packets: u64,
    }

    struct AnomalyConfig: 16 {
        detect_xmas: u32,
        detect_null: u32,
        detect_fin_only: u32,
        action: u32,
    }
}

impl From<IpAddr> for IpKey {
    fn from(ip: IpAddr) -> Self {
        let mut addr = [0; 16];
        let family = match ip.to_canonical() {
            IpAddr::V4(v4) => {
                addr[..4].copy_from_slice(&v4.octets());
                FAMILY_IPV4
            }
            IpAddr::V6(v6) => {
                addr = v6.octets();
                FAMILY_IPV6
            }
        };
        Self {
            family,
            pad: [0; 3],
            addr,
        }
    }
}

impl IpKey {
    /// The address, or `None` for a key of an unknown family.
    pub fn address(&self) -> Option<IpAddr> {
        match self.family {
            FAMILY_IPV4 => self.addr.first_chunk::<4>().map(|v4| IpAddr::from(*v4)),
            FAMILY_IPV6 => Some(IpAddr::from(self.addr)),
            _ => None,
        }
    }
}

impl PerfEventData {
    /// `None` when the record is shorter than the struct.
    pub fn from_record(record: &[u8]) -> Option<Self> {
        read_prefix(record)
    }
}

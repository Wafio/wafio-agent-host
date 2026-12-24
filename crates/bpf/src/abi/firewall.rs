//! Keys and values of the XDP and TC objects (`wafio_common.h`, `wafio_xdp.c`, `wafio_tc.c`).

use std::net::IpAddr;

use super::{c_structs, read_prefix};

pub const FAMILY_IPV4: u8 = 2;
pub const FAMILY_IPV6: u8 = 10;
/// Families of the `/0` entries of the egress blocklist; the rest of the key is zero.
pub const FAMILY_ANY_IPV4: u8 = 0xFD;
pub const FAMILY_ANY_IPV6: u8 = 0xFE;

/// What happens to a packet: the `action` of the events and of the configs.
pub const ACTION_ALLOW: u32 = 0;
pub const ACTION_DROP: u32 = 1;
pub const ACTION_LOG: u32 = 2;
pub const ACTION_RATELIMIT: u32 = 3;
/// Monitor mode let the packet pass.
pub const ACTION_WOULD_DROP: u32 = 4;

/// `IpListVal::rule_type`.
pub const RULE_BLOCKLIST: u32 = 1;
pub const RULE_ALLOWLIST: u32 = 2;
/// A jail entry a holder of the jail token added; the only kind that a full jail gives up.
pub const RULE_JAIL_PUSH: u32 = 4;

/// `PerfEventData::reason`.
pub const REASON_BLOCKLIST: u8 = 1;
pub const REASON_RATELIMIT_PPS: u8 = 2;
pub const REASON_RATELIMIT_BPS: u8 = 3;
pub const REASON_SYNFLOOD: u8 = 4;
pub const REASON_CONNTRACK: u8 = 5;
pub const REASON_GEOBLOCK: u8 = 6;
pub const REASON_PORT_SCAN: u8 = 7;
pub const REASON_ALLOWLIST: u8 = 8;
pub const REASON_HTTP_PATTERN: u8 = 9;
pub const REASON_PAYLOAD_SIZE: u8 = 10;
pub const REASON_PORT_POLICY: u8 = 11;
pub const REASON_EGRESS_IP: u8 = 12;
pub const REASON_PACKET_PARSE: u8 = 13;

/// `AllowVal::flags`: the prefix is allowed on every port.
pub const ALLOW_FLAG_ALL: u32 = 1;
pub const MAX_ALLOW_SCOPES: usize = 8;
pub const MAX_SCAN_PORTS: usize = 32;
/// Entries of the map of control plane endpoints.
pub const MAX_CP_ENDPOINTS: usize = 16;

/// `PortPolicyKey::direction`.
pub const PORT_DIR_INGRESS: u8 = 0;
pub const PORT_DIR_EGRESS: u8 = 1;
pub const PORT_DIR_BOTH: u8 = 2;

/// `ConnVal::tcp_state`.
pub const CONN_NEW: u32 = 0;
pub const CONN_ESTABLISHED: u32 = 1;
pub const CONN_FIN: u32 = 2;
pub const CONN_RESET: u32 = 3;

/// Bits of `ConnVal::flags_seen` above the TCP flags. The host sent data on an inbound connection.
pub const CONN_HOST_ACKED: u32 = 1 << 28;
/// The host accepted the inbound connection.
pub const CONN_VERIFIED: u32 = 1 << 29;
/// The remote side of a flow this host opened.
pub const CONN_REPLY: u32 = 1 << 30;
/// This host opened the flow.
pub const CONN_OUTBOUND: u32 = 1 << 31;

/// `PortPolicyConfig::other_protocols`: what a default deny does with protocols no rule names. Ingress in bits 0 to 7,
/// egress in bits 8 to 15.
pub const OTHER_PROTOCOLS_ALLOW: u32 = 0;
pub const OTHER_PROTOCOLS_ESSENTIAL: u32 = 1;
pub const OTHER_PROTOCOLS_DENY: u32 = 2;
/// In bits 16 to 23 of the same field: only root and the users in `FirewallMaps::agent_uids` open connections to the
/// control plane past the egress policy.
pub const CONTROL_PLANE_AGENTS_ONLY: u32 = 1;

/// `PerfEventData::tcp_flags` of an ICMP message that was cut off before its type.
pub const ICMP_TYPE_UNREAD: u8 = 255;

/// How long a flow without packets stays in the connection table.
pub const CONN_TCP_TTL_NS: u64 = 300_000_000_000;
pub const CONN_TCP_ESTABLISHED_TTL_NS: u64 = 432_000_000_000_000;
pub const CONN_UDP_TTL_NS: u64 = 30_000_000_000;

/// Values of the country prefixes.
pub const GEO_CIDR_BLOCKED: u8 = 1;
pub const GEO_CIDR_ALLOWED: u8 = 2;

/// `GeoConfig::mode`.
pub const GEO_MODE_BLOCK: u32 = 0;
pub const GEO_MODE_ALLOW: u32 = 1;

/// `PerfEventData::rule_id` of a drop by country: the mode that dropped it.
pub const GEO_EVENT_BLOCK_MODE: u32 = 1;
pub const GEO_EVENT_ALLOW_MODE: u32 = 2;

/// Slots of `FirewallMaps::state_full`.
pub const STATE_FULL_RATE: u32 = 0;
pub const STATE_FULL_SYN: u32 = 1;
pub const STATE_FULL_PORT_SCAN: u32 = 2;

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

    /// One record of the perf buffers. `tcp_flags` of an ICMP message is its type.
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
        other_protocols: u32,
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
    /// The address, an IPv4-mapped one as IPv4. `None` for a key of another family: a packet the parser refused has
    /// family 0; report it as `::`.
    pub fn address(&self) -> Option<IpAddr> {
        match self.family {
            FAMILY_IPV4 => self.addr.first_chunk::<4>().map(|v4| IpAddr::from(*v4)),
            FAMILY_IPV6 => Some(IpAddr::from(self.addr).to_canonical()),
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

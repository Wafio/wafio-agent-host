//! The maps of the XDP and TC objects. `None` is a map that objects of an older release lack.

use aya::Ebpf;

use crate::{
    BoxMap, MapError, PerCpu,
    abi::{
        AllowVal, AnomalyConfig, BandwidthState, BlockVal, ConnKey, ConnVal, CpEndpointKey,
        GeoConfig, GeoCountryVal, GeoVal, GlobalConfig, IpKey, IpListVal, MetricsVal,
        PortPolicyConfig, PortPolicyKey, PortPolicyVal, PortScanConfig, PortScanState, Prefix4Key,
        Prefix6Key, RateConfig, RateState, SynState,
    },
    map::{Objects, array, hash, lpm, per_cpu_array},
};

pub struct FirewallMaps {
    pub config: BoxMap<u32, GlobalConfig>,
    pub allow4: Option<BoxMap<Prefix4Key, AllowVal>>,
    pub allow6: Option<BoxMap<Prefix6Key, AllowVal>>,
    pub block4: Option<BoxMap<Prefix4Key, BlockVal>>,
    pub block6: Option<BoxMap<Prefix6Key, BlockVal>>,
    pub jail: BoxMap<IpKey, IpListVal>,
    pub rate_config: BoxMap<u32, RateConfig>,
    pub rate_state: BoxMap<IpKey, RateState>,
    pub syn_state: BoxMap<IpKey, SynState>,
    pub conntrack: BoxMap<ConnKey, ConnVal>,
    /// Inbound flows that take no handshake: every protocol but TCP. Without it they are in `conntrack`.
    pub conntrack_in: Option<BoxMap<ConnKey, ConnVal>>,
    pub port_scan: BoxMap<IpKey, PortScanState>,
    pub port_scan_config: BoxMap<u32, PortScanConfig>,
    pub anomaly_config: BoxMap<u32, AnomalyConfig>,
    pub geoip: BoxMap<IpKey, GeoVal>,
    pub geo_blocked: BoxMap<u16, GeoCountryVal>,
    pub geo_config: Option<BoxMap<u32, GeoConfig>>,
    pub geo_cidr4: BoxMap<Prefix4Key, u8>,
    pub geo_cidr6: BoxMap<Prefix6Key, u8>,
    pub geo_local4: Option<BoxMap<Prefix4Key, u8>>,
    pub geo_local6: Option<BoxMap<Prefix6Key, u8>>,
    pub port_policy: BoxMap<PortPolicyKey, PortPolicyVal>,
    pub port_policy_config: BoxMap<u32, PortPolicyConfig>,
    pub egress_blocklist: BoxMap<IpKey, IpListVal>,
    pub egress_subnet4: Option<BoxMap<Prefix4Key, IpListVal>>,
    pub egress_subnet6: Option<BoxMap<Prefix6Key, IpListVal>>,
    pub cp_endpoints: Option<BoxMap<CpEndpointKey, u32>>,
    /// The users of the agents, for [`CONTROL_PLANE_AGENTS_ONLY`](crate::abi::CONTROL_PLANE_AGENTS_ONLY).
    pub agent_uids: Option<BoxMap<u32, u32>>,
    pub bandwidth: BoxMap<IpKey, BandwidthState>,
    pub metrics: BoxMap<u32, PerCpu<MetricsVal>>,
    /// Inserts the full state maps refused. Slot 0: rate, slot 1: SYN, slot 2: port scan.
    pub state_full: Option<BoxMap<u32, PerCpu<u64>>>,
}

impl FirewallMaps {
    /// The maps of the two loaded objects; a map both have is the XDP one, which TC was given.
    pub(crate) fn take(xdp: &mut Ebpf, tc: &mut Ebpf) -> Result<Self, MapError> {
        let mut from = Objects(vec![xdp, tc]);
        Ok(Self {
            config: from.required("wafio_config", array)?,
            allow4: from.optional("wafio_allow4", lpm)?,
            allow6: from.optional("wafio_allow6", lpm)?,
            block4: from.optional("wafio_block4", lpm)?,
            block6: from.optional("wafio_block6", lpm)?,
            jail: from.required("wafio_jail", hash)?,
            rate_config: from.required("wafio_rate_config", array)?,
            rate_state: from.required("wafio_rate_state", hash)?,
            syn_state: from.required("wafio_syn_state", hash)?,
            conntrack: from.required("wafio_conntrack", hash)?,
            conntrack_in: from.optional("wafio_conntrack_in", hash)?,
            port_scan: from.required("wafio_portscan", hash)?,
            port_scan_config: from.required("wafio_portscan_config", array)?,
            anomaly_config: from.required("wafio_anomaly_config", array)?,
            geoip: from.required("wafio_geoip", hash)?,
            geo_blocked: from.required("wafio_geo_blocked", hash)?,
            geo_config: from.optional("wafio_geo_config", array)?,
            geo_cidr4: from.required("wafio_geo_cidr4", lpm)?,
            geo_cidr6: from.required("wafio_geo_cidr6", lpm)?,
            geo_local4: from.optional("wafio_geo_local4", lpm)?,
            geo_local6: from.optional("wafio_geo_local6", lpm)?,
            port_policy: from.required("wafio_port_policy", hash)?,
            port_policy_config: from.required("wafio_port_policy_config", array)?,
            egress_blocklist: from.required("wafio_egress_blocklist", hash)?,
            egress_subnet4: from.optional("wafio_egress_subnet_v4", lpm)?,
            egress_subnet6: from.optional("wafio_egress_subnet_v6", lpm)?,
            cp_endpoints: from.optional("wafio_cp_endpoints", hash)?,
            agent_uids: from.optional("wafio_agent_uids", hash)?,
            bandwidth: from.required("wafio_bandwidth", hash)?,
            metrics: from.required("wafio_metrics", per_cpu_array)?,
            state_full: from.optional("wafio_state_full", per_cpu_array)?,
        })
    }
}

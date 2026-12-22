//! The maps of the XDP and TC objects. `None` is a map that objects of an older release lack.

use crate::{
    BoxMap, PerCpu,
    abi::{
        AllowVal, AnomalyConfig, BandwidthState, BlockVal, ConnKey, ConnVal, CpEndpointKey,
        GeoConfig, GeoCountryVal, GeoVal, GlobalConfig, IpKey, IpListVal, MetricsVal,
        PortPolicyConfig, PortPolicyKey, PortPolicyVal, PortScanConfig, PortScanState, Prefix4Key,
        Prefix6Key, RateConfig, RateState, SynState,
    },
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
    pub bandwidth: BoxMap<IpKey, BandwidthState>,
    pub metrics: BoxMap<u32, PerCpu<MetricsVal>>,
    /// Inserts the full state maps refused. Slot 0: rate, slot 1: SYN, slot 2: port scan.
    pub state_full: Option<BoxMap<u32, PerCpu<u64>>>,
}

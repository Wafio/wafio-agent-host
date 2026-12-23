//! The switches and limits, between the policy and the four config maps.

use wafio_host_bpf::{FirewallMaps, MapError, abi};
use wafio_host_model::firewall::{
    AnomalyConfig, FullConfig, GlobalConfig, PortScanConfig, RateConfig,
};

const NANOS_PER_MS: u64 = 1_000_000;

#[cfg(test)]
mod tests;

/// The one value of an array map.
const SLOT: u32 = 0;

pub(crate) fn global_value(config: &GlobalConfig) -> abi::GlobalConfig {
    abi::GlobalConfig {
        enabled: config.enabled.into(),
        mode: config.monitor_only.into(),
        log_allowed: config.log_allowed.into(),
        log_blocked: config.log_blocked.into(),
        enable_conntrack: config.enable_conntrack.into(),
        enable_synflood: config.enable_synflood.into(),
        enable_ratelimit: config.enable_ratelimit.into(),
        enable_geoblock: config.enable_geoblock.into(),
        max_payload_bytes: config.max_payload_bytes,
    }
}

fn global_of(value: &abi::GlobalConfig) -> GlobalConfig {
    GlobalConfig {
        enabled: value.enabled != 0,
        monitor_only: value.mode != 0,
        log_allowed: value.log_allowed != 0,
        log_blocked: value.log_blocked != 0,
        enable_conntrack: value.enable_conntrack != 0,
        enable_synflood: value.enable_synflood != 0,
        enable_ratelimit: value.enable_ratelimit != 0,
        enable_geoblock: value.enable_geoblock != 0,
        max_payload_bytes: value.max_payload_bytes,
    }
}

/// What a detector does with a hit: drop it, or only log it.
fn action(drop: bool) -> u32 {
    if drop {
        abi::ACTION_DROP
    } else {
        abi::ACTION_LOG
    }
}

/// `check` the config first: a window past its range would wrap.
pub(crate) fn rate_value(config: &RateConfig) -> abi::RateConfig {
    abi::RateConfig {
        window_ns: config.window_ms.saturating_mul(NANOS_PER_MS),
        max_pps: config.max_pps,
        max_bps: config.max_bps,
        max_syn_pps: config.max_syn_pps,
        burst_pps: config.burst_pps,
        burst_syn: config.burst_syn,
        action: action(config.drop_on_limit),
        syn_pressure_pps: config.syn_pressure_pps,
        pad: 0,
    }
}

fn rate_of(value: &abi::RateConfig) -> RateConfig {
    RateConfig {
        window_ms: value.window_ns / NANOS_PER_MS,
        max_pps: value.max_pps,
        max_bps: value.max_bps,
        max_syn_pps: value.max_syn_pps,
        burst_pps: value.burst_pps,
        burst_syn: value.burst_syn,
        drop_on_limit: value.action == abi::ACTION_DROP,
        syn_pressure_pps: value.syn_pressure_pps,
    }
}

pub(crate) fn anomaly_value(config: &AnomalyConfig) -> abi::AnomalyConfig {
    abi::AnomalyConfig {
        detect_xmas: config.detect_xmas.into(),
        detect_null: config.detect_null.into(),
        detect_fin_only: config.detect_fin_only.into(),
        action: action(config.drop_on_detect),
    }
}

fn anomaly_of(value: &abi::AnomalyConfig) -> AnomalyConfig {
    AnomalyConfig {
        detect_xmas: value.detect_xmas != 0,
        detect_null: value.detect_null != 0,
        detect_fin_only: value.detect_fin_only != 0,
        drop_on_detect: value.action == abi::ACTION_DROP,
    }
}

/// A scan that is off is all zeros: the dataplane reads `max_unique_ports` as the switch.
pub(crate) fn port_scan_value(config: &PortScanConfig) -> abi::PortScanConfig {
    if !config.enabled {
        return abi::PortScanConfig::default();
    }
    abi::PortScanConfig {
        window_ns: config.window_ms.saturating_mul(NANOS_PER_MS),
        max_unique_ports: config.max_unique_ports,
        action: action(config.drop_on_detect),
    }
}

fn port_scan_of(value: &abi::PortScanConfig) -> PortScanConfig {
    PortScanConfig {
        enabled: value.max_unique_ports > 0,
        window_ms: value.window_ns / NANOS_PER_MS,
        max_unique_ports: value.max_unique_ports,
        drop_on_detect: value.action == abi::ACTION_DROP,
    }
}

/// The values the maps cannot hold.
pub(crate) fn check(config: &FullConfig) -> Result<(), String> {
    config.rate.check()?;
    config.port_scan.check()
}

/// The global switches must be readable; a detector whose map is not reads as off.
pub(crate) fn read(maps: &FirewallMaps) -> Result<FullConfig, MapError> {
    let global = maps.config.get(&SLOT)?.unwrap_or_default();
    let rate = maps.rate_config.get(&SLOT).ok().flatten();
    let anomaly = maps.anomaly_config.get(&SLOT).ok().flatten();
    let port_scan = maps.port_scan_config.get(&SLOT).ok().flatten();
    Ok(FullConfig {
        global: global_of(&global),
        rate: rate.as_ref().map(rate_of).unwrap_or_default(),
        anomaly: anomaly.as_ref().map(anomaly_of).unwrap_or_default(),
        port_scan: port_scan.as_ref().map(port_scan_of).unwrap_or_default(),
    })
}

/// Writes the switches first and the detector limits after them. The error names the map.
pub(crate) fn write(
    maps: &mut FirewallMaps,
    config: &FullConfig,
) -> Result<(), (&'static str, MapError)> {
    maps.config
        .insert(&SLOT, &global_value(&config.global))
        .map_err(|error| ("config", error))?;
    maps.rate_config
        .insert(&SLOT, &rate_value(&config.rate))
        .map_err(|error| ("rate config", error))?;
    maps.anomaly_config
        .insert(&SLOT, &anomaly_value(&config.anomaly))
        .map_err(|error| ("anomaly config", error))?;
    maps.port_scan_config
        .insert(&SLOT, &port_scan_value(&config.port_scan))
        .map_err(|error| ("port scan config", error))
}

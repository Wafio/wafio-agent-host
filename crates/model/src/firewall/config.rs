//! The switches and limits of the dataplane.

use std::ops::RangeInclusive;

use serde::{Deserialize, Serialize};

use crate::wire;

/// The distinct ports the table of one source holds (`MAX_SCAN_PORTS`); a higher threshold is never reached.
const SCAN_PORTS: u32 = 32;
/// The rate and port scan windows the nanosecond arithmetic of the dataplane allows.
const WINDOW_MS: RangeInclusive<u64> = 10..=60_000;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FullConfig {
    #[serde(deserialize_with = "wire::object")]
    pub global: GlobalConfig,
    #[serde(deserialize_with = "wire::object")]
    pub rate: RateConfig,
    #[serde(deserialize_with = "wire::object")]
    pub anomaly: AnomalyConfig,
    #[serde(deserialize_with = "wire::object")]
    pub port_scan: PortScanConfig,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct GlobalConfig {
    pub enabled: bool,
    pub monitor_only: bool,
    pub log_allowed: bool,
    pub log_blocked: bool,
    pub enable_conntrack: bool,
    pub enable_synflood: bool,
    pub enable_ratelimit: bool,
    pub enable_geoblock: bool,
    pub max_payload_bytes: u32,
}

/// Rates are per second, bursts are extra packets in each window, and `max_bps` counts bytes.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RateConfig {
    pub window_ms: u64,
    pub max_pps: u32,
    pub max_bps: u32,
    pub max_syn_pps: u32,
    pub burst_pps: u32,
    pub burst_syn: u32,
    pub drop_on_limit: bool,
    pub syn_pressure_pps: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AnomalyConfig {
    pub detect_xmas: bool,
    pub detect_null: bool,
    pub detect_fin_only: bool,
    pub drop_on_detect: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PortScanConfig {
    pub enabled: bool,
    pub window_ms: u64,
    pub max_unique_ports: u32,
    pub drop_on_detect: bool,
}

impl FullConfig {
    /// What a started agent runs until it has a policy: log, never drop.
    pub fn startup() -> Self {
        Self {
            global: GlobalConfig {
                enabled: true,
                monitor_only: true,
                log_blocked: true,
                enable_conntrack: true,
                enable_synflood: true,
                enable_ratelimit: true,
                ..GlobalConfig::default()
            },
            rate: RateConfig {
                window_ms: 1000,
                max_pps: 10_000,
                max_bps: 12_500_000,
                max_syn_pps: 1000,
                burst_pps: 2000,
                burst_syn: 200,
                drop_on_limit: false,
                syn_pressure_pps: 50_000,
            },
            anomaly: AnomalyConfig {
                detect_xmas: true,
                detect_null: true,
                detect_fin_only: true,
                drop_on_detect: false,
            },
            port_scan: PortScanConfig::default(),
        }
    }
}

impl RateConfig {
    /// The error names the field and its range.
    pub fn check(&self) -> Result<(), String> {
        if self.window_ms != 0 && !WINDOW_MS.contains(&self.window_ms) {
            return Err("rate window_ms must be 0 (default) or in 10..60000".to_owned());
        }
        let pps = self.max_pps.checked_add(self.burst_pps);
        let syn = self.max_syn_pps.checked_add(self.burst_syn);
        if pps.is_none() || syn.is_none() {
            return Err("rate plus burst exceeds supported limit".to_owned());
        }
        Ok(())
    }
}

impl PortScanConfig {
    /// A disabled scan is not checked.
    pub fn check(&self) -> Result<(), String> {
        if !self.enabled {
            return Ok(());
        }
        if !(1..=SCAN_PORTS).contains(&self.max_unique_ports) {
            return Err(format!("max_unique_ports must be in 1..{SCAN_PORTS}"));
        }
        if !WINDOW_MS.contains(&self.window_ms) {
            return Err("port scan window_ms must be in 10..60000".to_owned());
        }
        Ok(())
    }

    /// Lowers a threshold the dataplane cannot count to and turns dropping off with it. `true` when it did.
    pub fn normalize(&mut self) -> bool {
        // The dataplane only logged such a threshold, so the lowered one must not start to drop.
        let too_high = self.enabled && self.max_unique_ports > SCAN_PORTS;
        if too_high {
            self.max_unique_ports = SCAN_PORTS;
            self.drop_on_detect = false;
        }
        too_high
    }
}

#[cfg(test)]
mod tests;

//! The switches and limits of the dataplane.

#![allow(
    unused_variables,
    dead_code,
    reason = "stub: remove with the first real body"
)]

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FullConfig {
    pub global: GlobalConfig,
    pub rate: RateConfig,
    pub anomaly: AnomalyConfig,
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
    /// What a started agent runs until it has a policy, and what a desired state without `config` means: log, never drop.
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
        todo!()
    }
}

impl PortScanConfig {
    pub fn check(&self) -> Result<(), String> {
        todo!()
    }

    /// Lowers a threshold the dataplane cannot count to and turns dropping off with it. `true` when it did.
    pub fn normalize(&mut self) -> bool {
        todo!()
    }
}

//! Facts about the host. Each is best effort: an unknown one is left out.

mod address;
mod parse;
mod system;

use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct HostInfo {
    pub hostname: String,
    pub os: &'static str,
    pub os_version: String,
    pub kernel_name: String,
    pub kernel_release: String,
    /// The name the control plane knows: `amd64`, `arm64`.
    pub arch: &'static str,
    pub cpu_count: usize,
    #[serde(skip_serializing_if = "is_empty")]
    pub cpu_model: String,
    #[serde(skip_serializing_if = "is_empty")]
    pub cpu_mhz: f64,
    pub memory_total_bytes: u64,
    #[serde(skip_serializing_if = "is_empty")]
    pub memory_used_bytes: u64,
    #[serde(skip_serializing_if = "is_empty")]
    pub memory_free_bytes: u64,
    #[serde(skip_serializing_if = "is_empty")]
    pub load_avg_1: f64,
    #[serde(skip_serializing_if = "is_empty")]
    pub load_avg_5: f64,
    #[serde(skip_serializing_if = "is_empty")]
    pub load_avg_15: f64,
    pub uptime_seconds: i64,
    /// Unix seconds.
    pub boot_time: i64,
    pub agent_version: String,
    pub agent_kind: &'static str,
    #[serde(skip_serializing_if = "is_empty")]
    pub distro: String,
    #[serde(skip_serializing_if = "is_empty")]
    pub distro_like: String,
    #[serde(skip_serializing_if = "is_empty")]
    pub virt_type: String,
    #[serde(skip_serializing_if = "is_empty")]
    pub public_ip: String,
    #[serde(skip_serializing_if = "is_empty")]
    pub timezone: String,
    #[serde(skip_serializing_if = "is_empty")]
    pub disk_total_bytes: u64,
    #[serde(skip_serializing_if = "is_empty")]
    pub disk_free_bytes: u64,
    #[serde(skip_serializing_if = "is_empty")]
    pub primary_ip: String,
    #[serde(skip_serializing_if = "is_empty")]
    pub primary_interface: String,
    #[serde(skip_serializing_if = "is_empty")]
    pub selinux_mode: String,
    #[serde(skip_serializing_if = "is_empty")]
    pub apparmor: String,
    #[serde(skip_serializing_if = "is_empty")]
    pub bpf_lsm: String,
    #[serde(skip_serializing_if = "is_empty")]
    pub container_runtime: String,
    #[serde(skip_serializing_if = "is_empty")]
    pub binary_path: String,
    #[serde(skip_serializing_if = "is_empty")]
    pub install_dir: String,
    #[serde(skip_serializing_if = "is_empty")]
    pub service_name: String,
    #[serde(skip_serializing_if = "is_empty")]
    pub service_user: String,
    /// Empty when unknown; the control plane then assumes 22.
    #[serde(skip_serializing_if = "is_empty")]
    pub ssh_ports: Vec<u16>,
    #[serde(skip_serializing_if = "is_empty")]
    pub firewall_features: Vec<&'static str>,
}

impl HostInfo {
    /// Reads /proc, /sys and /etc. The ports and the firewall features come from the caller.
    /// Call it once and [`refresh`](Self::refresh) a copy: the first call may run `systemd-detect-virt`.
    pub fn collect(agent_version: &str) -> Self {
        let mut info = system::fixed(agent_version);
        info.refresh();
        info
    }

    /// Reads again what changes while the agent runs.
    pub fn refresh(&mut self) {
        let now = unix_now();
        self.uptime_seconds = now.saturating_sub(self.boot_time);
        system::changing(self);
    }
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs() as i64)
}

fn is_empty<T: Default + PartialEq>(value: &T) -> bool {
    *value == T::default()
}

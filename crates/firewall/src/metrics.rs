//! Sums the per-CPU counters and derives the rates.

use std::time::Instant;

use wafio_host_bpf::{FirewallMaps, MapError};
use wafio_host_model::{Timestamp, firewall::FirewallMetrics};

#[cfg(test)]
mod tests;

/// The counters summed over the CPUs; rates and timestamp are left 0.
pub(crate) fn read(maps: &FirewallMaps) -> Result<FirewallMetrics, MapError> {
    let per_cpu = maps.metrics.get(&0)?.unwrap_or_default();
    let mut sum = FirewallMetrics::default();
    for cpu in &per_cpu.0 {
        sum.rx_packets += cpu.rx_packets;
        sum.rx_bytes += cpu.rx_bytes;
        sum.tx_packets += cpu.tx_packets;
        sum.tx_bytes += cpu.tx_bytes;
        sum.dropped_packets += cpu.dropped_packets;
        sum.dropped_bytes += cpu.dropped_bytes;
        sum.ratelimited_packets += cpu.ratelimited_packets;
        sum.synflood_drops += cpu.synflood_drops;
        sum.blocklist_drops += cpu.blocklist_drops;
        sum.allowlist_passes += cpu.allowlist_passes;
        sum.geoblock_drops += cpu.geoblock_drops;
        sum.conntrack_entries += cpu.conntrack_entries;
        sum.port_scan_drops += cpu.port_scan_drops;
        sum.port_policy_drops += cpu.port_policy_drops;
        sum.egress_ip_drops += cpu.egress_ip_drops;
        sum.would_drop_packets += cpu.would_drop_packets;
        sum.would_drop_bytes += cpu.would_drop_bytes;
        sum.state_table_full += cpu.state_table_full;
        sum.packet_parse_failures += cpu.packet_parse_failures;
        sum.syn_pressure_drops += cpu.syn_pressure_drops;
    }
    Ok(sum)
}

/// The last reading of the poller.
#[derive(Default)]
pub(crate) struct Readings(Option<(Instant, FirewallMetrics)>);

impl Readings {
    /// Keeps a reading taken at `at`, with the received rates since the one before and the share of dropped packets.
    pub fn take(&mut self, mut reading: FirewallMetrics, at: Instant, wall: Timestamp) {
        reading.timestamp = wall;
        if let Some((before, last)) = &self.0 {
            let seconds = at.duration_since(*before).as_secs_f64();
            if seconds > 0.0 {
                let delta = |now: u64, then: u64| now.saturating_sub(then) as f64 / seconds;
                reading.pps = delta(reading.rx_packets, last.rx_packets);
                reading.bps = delta(reading.rx_bytes, last.rx_bytes);
            }
        }
        let total = reading.rx_packets + reading.tx_packets;
        if total > 0 {
            reading.drop_rate_pct = reading.dropped_packets as f64 / total as f64 * 100.0;
        }
        self.0 = Some((at, reading));
    }

    pub fn latest(&self) -> Option<FirewallMetrics> {
        self.0.as_ref().map(|(_, reading)| reading.clone())
    }
}

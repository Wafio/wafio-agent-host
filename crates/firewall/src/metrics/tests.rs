//! Sums over the CPUs and the derived rates.

use std::time::Duration;

use wafio_host_bpf::{PerCpu, abi::MetricsVal, fake::firewall_maps};

use super::*;
use crate::test_support::now;

#[test]
fn counters_are_summed_over_the_cpus() {
    let mut maps = firewall_maps();
    let cpu = |rx_packets, dropped_packets| MetricsVal {
        rx_packets,
        rx_bytes: rx_packets * 100,
        dropped_packets,
        ..MetricsVal::default()
    };
    maps.metrics
        .insert(&0, &PerCpu(vec![cpu(5, 1), cpu(7, 2)]))
        .unwrap();
    let sum = read(&maps).unwrap();
    assert_eq!(
        (sum.rx_packets, sum.rx_bytes, sum.dropped_packets),
        (12, 1200, 3)
    );
}

#[test]
fn rates_come_from_two_readings() {
    let reading = |rx_packets, rx_bytes, dropped_packets| FirewallMetrics {
        rx_packets,
        rx_bytes,
        dropped_packets,
        ..FirewallMetrics::default()
    };
    let mut readings = Readings::default();
    assert!(readings.latest().is_none());
    let start = Instant::now();
    readings.take(reading(100, 1000, 0), start, now().wall);
    assert_eq!(readings.latest().unwrap().pps, 0.0);
    readings.take(
        reading(200, 5000, 50),
        start + Duration::from_secs(2),
        now().wall,
    );
    let latest = readings.latest().unwrap();
    assert_eq!(
        (latest.pps, latest.bps, latest.drop_rate_pct),
        (50.0, 2000.0, 25.0)
    );
    assert_eq!(latest.timestamp, now().wall);
}

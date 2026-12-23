//! The config maps against the golden values.

use serde_json::json;
use wafio_host_bpf::fake::firewall_maps;
use wafio_host_golden::{Case, load};

use super::*;
use crate::test_support::Watcher;

#[test]
fn golden_values() {
    for case in load::<Vec<Case<FullConfig>>>("config_values") {
        let config = &case.input;
        let actual = match check(config) {
            Ok(()) => {
                let global = global_value(&config.global);
                let rate = rate_value(&config.rate);
                let anomaly = anomaly_value(&config.anomaly);
                let scan = port_scan_value(&config.port_scan);
                json!({
                    "global": {
                        "enabled": global.enabled,
                        "mode": global.mode,
                        "log_allowed": global.log_allowed,
                        "log_blocked": global.log_blocked,
                        "enable_conntrack": global.enable_conntrack,
                        "enable_synflood": global.enable_synflood,
                        "enable_ratelimit": global.enable_ratelimit,
                        "enable_geoblock": global.enable_geoblock,
                        "max_payload_bytes": global.max_payload_bytes,
                    },
                    "rate": {
                        "window_ns": rate.window_ns,
                        "max_pps": rate.max_pps,
                        "max_bps": rate.max_bps,
                        "max_syn_pps": rate.max_syn_pps,
                        "burst_pps": rate.burst_pps,
                        "burst_syn": rate.burst_syn,
                        "action": rate.action,
                        "syn_pressure_pps": rate.syn_pressure_pps,
                    },
                    "anomaly": {
                        "detect_xmas": anomaly.detect_xmas,
                        "detect_null": anomaly.detect_null,
                        "detect_fin_only": anomaly.detect_fin_only,
                        "action": anomaly.action,
                    },
                    "port_scan": {
                        "window_ns": scan.window_ns,
                        "max_unique_ports": scan.max_unique_ports,
                        "action": scan.action,
                    },
                })
            }
            Err(error) => json!({ "error": error }),
        };
        case.check(&actual);
    }
}

#[test]
fn a_written_config_reads_back() {
    let mut maps = firewall_maps();
    let mut config = FullConfig::startup();
    config.anomaly.detect_xmas = true;
    config.anomaly.drop_on_detect = true;
    config.port_scan = PortScanConfig {
        enabled: true,
        window_ms: 5000,
        max_unique_ports: 20,
        drop_on_detect: true,
    };
    write(&mut maps, &config).unwrap();
    assert_eq!(read(&maps).unwrap(), config);
}

#[test]
fn a_failed_write_names_its_map_and_stops() {
    let mut maps = firewall_maps();
    let watcher = Watcher::default();
    watcher.watch(&mut maps);
    watcher.fail_after(1);
    let (part, _) = write(&mut maps, &FullConfig::startup()).unwrap_err();
    assert_eq!(part, "rate config");
    assert_eq!(watcher.log(), ["insert config"]);
}

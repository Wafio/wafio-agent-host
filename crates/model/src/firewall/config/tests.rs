use serde::Deserialize;
use serde_json::{Value, json};
use wafio_host_golden::{assert_matches, load};

use super::*;

#[derive(Deserialize)]
struct Case {
    name: String,
    rate: Option<RateConfig>,
    port_scan: Option<PortScanConfig>,
    #[serde(default)]
    expected_error: String,
    expected_normalized: Option<Value>,
}

#[test]
fn golden_rate_and_port_scan_checks() {
    for case in load::<Vec<Case>>("config_validation") {
        if let Some(rate) = case.rate {
            let error = rate.check().err().unwrap_or_default();
            assert_eq!(error, case.expected_error, "{}", case.name);
        }
        if let Some(mut scan) = case.port_scan {
            let error = scan.check().err().unwrap_or_default();
            assert_eq!(error, case.expected_error, "{}", case.name);
            let normalized = scan.normalize().then(|| json!(scan));
            assert_eq!(
                normalized.is_some(),
                case.expected_normalized.is_some(),
                "{}",
                case.name
            );
            if let (Some(expected), Some(actual)) = (&case.expected_normalized, normalized) {
                assert_matches(&case.name, expected, &actual);
            }
        }
    }
}

#[test]
fn a_lowered_port_scan_threshold_passes_and_never_starts_to_drop() {
    let mut scan = PortScanConfig {
        enabled: true,
        window_ms: 10_000,
        max_unique_ports: 64,
        drop_on_detect: true,
    };
    assert!(scan.check().is_err());
    assert!(scan.normalize());
    assert_eq!((scan.max_unique_ports, scan.drop_on_detect), (32, false));
    assert_eq!(scan.check(), Ok(()));
    scan.drop_on_detect = true;
    assert!(!scan.normalize() && scan.drop_on_detect);
}

#[derive(Deserialize)]
struct Table {
    name: String,
    expected: Value,
}

#[test]
fn golden_startup_config_passes_its_own_checks() {
    let config = FullConfig::startup();
    assert_eq!(config.rate.check(), Ok(()));
    assert_eq!(config.port_scan.check(), Ok(()));
    let tables = load::<Vec<Table>>("tables");
    let find = |name: &str| &tables.iter().find(|t| t.name == name).unwrap().expected;
    assert_matches("default_config", find("default_config"), &config);
    assert_eq!(find("capacities")["port_scan_unique_ports"], SCAN_PORTS);
}

use serde_json::Value;
use wafio_host_golden::load;

use super::*;

#[test]
fn trace_configs_are_refused_as_the_control_plane_refuses_them() {
    let cases: Vec<Value> = load("config_validation");
    let mut seen = 0;
    for case in cases
        .iter()
        .filter(|case| case.get("trace_config").is_some())
    {
        let config: TraceConfig = serde_json::from_value(case["trace_config"].clone()).unwrap();
        let refused = config.check().err().map(|refused| refused.0);
        assert_eq!(
            refused.as_deref(),
            case["expected_error"].as_str(),
            "{}",
            case["name"]
        );
        seen += 1;
    }
    assert!(seen > 0);
}

#[test]
fn an_accepted_spelling_keeps_its_kernel_filter() {
    let config = |names: &[&str]| TraceConfig {
        event_types: names.iter().map(|name| (*name).to_owned()).collect(),
        min_severity: "CRITICAL".into(),
        ..TraceConfig::default()
    };
    assert_eq!(config(&["CONNECT"]).check(), Ok(()));
    assert_eq!(config(&["CONNECT"]).event_mask(), 1 << 3);
    assert_eq!(
        config(&["execve", "connect_exit"]).event_mask(),
        1 | 1 << 30
    );
    assert_eq!(config(&["open"]).event_mask(), 0);
    assert_eq!(config(&[]).event_mask(), u32::MAX);
}

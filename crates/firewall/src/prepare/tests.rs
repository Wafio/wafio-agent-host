//! The prepared state, against the golden cases.

use serde::Deserialize;
use serde_json::{Value, json};
use wafio_host_golden::{Case, load};
use wafio_host_model::firewall::{AllowlistEntry, FullConfig, PortScanConfig};

use super::*;

#[derive(Deserialize)]
struct Input {
    allowlist: Option<Vec<AllowlistEntry>>,
    allowlist_scoped: Option<Vec<AllowlistEntry>>,
    port_scan: Option<PortScanConfig>,
    scopes_supported: bool,
}

#[test]
fn golden_states() {
    for case in load::<Vec<Case<Input>>>("state_prep") {
        let input = &case.input;
        let mut state = DesiredState {
            allowlist: input.allowlist.clone(),
            allowlist_scoped: input.allowlist_scoped.clone(),
            config: input.port_scan.clone().map(|port_scan| FullConfig {
                port_scan,
                ..FullConfig::default()
            }),
            ..DesiredState::default()
        };
        let skipped = prepare(&mut state, input.scopes_supported);
        let entry = |entry: &AllowlistEntry| -> Value {
            let mut row = json!({ "ip": entry.ip });
            if !entry.ports.is_empty() {
                row["ports"] = json!(entry.ports);
            }
            row
        };
        case.check(&json!({
            "allowlist": state.allowlist.as_ref().map(|list| list.iter().map(entry).collect::<Vec<_>>()),
            "skipped": skipped,
            "port_scan": state.config.map(|config| config.port_scan),
        }));
    }
}

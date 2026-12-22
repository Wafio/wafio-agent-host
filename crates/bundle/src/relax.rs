//! Opens the control plane's path in a saved state whose endpoints could not be pinned.

use serde_json::{Map, Value, json};
use wafio_host_model::firewall::DesiredState;

/// The state with DNS allowed out, or `None` when it does not deny egress. The rules go last, so they win their slots.
pub(crate) fn relax_for_dns(state: &str) -> Option<String> {
    let parsed: DesiredState = serde_json::from_str(state).ok()?;
    let policy = parsed.port_policy_config?;
    if !policy.enabled || policy.default_egress != "deny" {
        return None;
    }
    // Edited as JSON, so keys this agent does not read stay.
    let mut fields: Map<String, Value> = serde_json::from_str(state).ok()?;
    let rules = fields.entry("port_policies").or_insert(Value::Null);
    if rules.is_null() {
        *rules = json!([]);
    }
    let rules = rules.as_array_mut()?;
    for proto in ["udp", "tcp"] {
        rules.push(json!({"port": 53, "proto": proto, "direction": "egress", "action": "allow"}));
    }
    serde_json::to_string(&fields).ok()
}

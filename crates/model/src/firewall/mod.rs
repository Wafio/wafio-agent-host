//! The host firewall as the control plane states it and as the agent reports it.

mod change;
mod config;
mod geo;
mod guard;
mod lists;
mod ports;
mod protocols;
mod report;
mod snapshot;
mod state;

pub use change::{ListChange, ListOutcome};
pub use config::{AnomalyConfig, FullConfig, GlobalConfig, PortScanConfig, RateConfig};
pub use geo::{CountryEntry, GeoMode, geo_ranges_fit, normalize_country};
pub use guard::{
    FeatureSet, GuardCode, GuardFinding, HostFacts, check_local_change, check_lockout,
};
pub use lists::{
    ALLOWLIST_CAPACITY, AllowlistEntry, BLOCKLIST_CAPACITY, BlocklistEntry,
    EGRESS_BLOCKLIST_CAPACITY, IpEntry, PortScope, check_egress_capacity, check_nesting,
    count_list_prefixes, lockout_escape, normalize_scopes,
};
pub use ports::{PortPolicy, PortPolicyConfig, PortPolicyKey, PortPolicySnapshot};
pub use protocols::{ControlPlaneEgress, OtherProtocols, protocol_name, protocol_without_ports};
pub use report::{
    ApplyReport, BASELINE_COVERAGE_NOTES, FirewallEvent, FirewallMetrics, GeoDegraded,
};
pub use snapshot::FirewallSnapshot;
pub use state::DesiredState;

/// Echoed input, short enough for an error message: at most 16 bytes, cut between characters.
pub fn clip(input: &str) -> String {
    if input.len() <= 16 {
        return input.to_owned();
    }
    format!("{}…", &input[..input.floor_char_boundary(16)])
}

/// Echoed input as a refusal quotes it: clipped, with quotes and control characters escaped as the control plane
/// writes them.
pub(crate) fn quoted(input: &str) -> String {
    let mut quoted = String::from("\"");
    for c in clip(input).chars() {
        match c {
            '"' | '\\' => quoted.extend(['\\', c]),
            '\x07' => quoted.push_str("\\a"),
            '\x08' => quoted.push_str("\\b"),
            '\x0b' => quoted.push_str("\\v"),
            '\x0c' => quoted.push_str("\\f"),
            '\n' => quoted.push_str("\\n"),
            '\r' => quoted.push_str("\\r"),
            '\t' => quoted.push_str("\\t"),
            // `escape_debug` leaves only printable characters and the apostrophe it escapes for `char`.
            '\'' => quoted.push(c),
            _ if c.escape_debug().len() == 1 => quoted.push(c),
            _ => {
                let code = u32::from(c);
                let (prefix, digits) = match code {
                    0..=0x1f | 0x7f => ("\\x", 2),
                    0x80..=0xffff => ("\\u", 4),
                    _ => ("\\U", 8),
                };
                quoted.push_str(&format!("{prefix}{code:0digits$x}"));
            }
        }
    }
    quoted.push('"');
    quoted
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn echoed_input_is_cut_between_characters() {
        assert_eq!(clip("0123456789abcdef"), "0123456789abcdef");
        assert_eq!(clip("0123456789abcdefg"), "0123456789abcdef…");
        assert_eq!(clip("0123456789abcde€"), "0123456789abcde…");
    }

    #[test]
    fn quotes_and_control_characters_are_escaped() {
        assert_eq!(quoted("a\"b\\c'd é"), r#""a\"b\\c'd é""#);
        assert_eq!(quoted("\0\n\u{a0}\u{2028}"), r#""\x00\n\u00a0\u2028""#);
    }
}

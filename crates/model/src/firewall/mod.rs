//! The host firewall as the control plane states it and as the agent reports it.

mod change;
mod config;
mod geo;
mod guard;
mod lists;
mod ports;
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
    AllowlistEntry, BlocklistEntry, IpEntry, PortScope, check_egress_capacity, check_nesting,
    lockout_escape, normalize_scopes,
};
pub use ports::{PortPolicy, PortPolicyConfig, PortPolicyKey, PortPolicySnapshot};
pub use report::{ApplyReport, FirewallEvent, FirewallMetrics, GeoDegraded};
pub use snapshot::FirewallSnapshot;
pub use state::DesiredState;

/// Echoed input, short enough for an error message.
pub fn clip(input: &str) -> String {
    match input.char_indices().nth(16) {
        Some((end, _)) => format!("{}…", &input[..end]),
        None => input.to_owned(),
    }
}

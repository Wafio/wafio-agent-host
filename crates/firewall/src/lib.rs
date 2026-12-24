//! The host firewall: applies a desired state to the BPF maps and reads the counters, connections and events back.

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

mod agent_users;
mod apply;
mod background;
mod clock;
mod config;
mod dataplane;
mod endpoints;
mod error;
mod events;
mod flow_policy;
mod forwarded_flows;
mod geo_apply;
mod geo_maps;
mod geo_plan;
mod geo_sync;
mod handle;
mod ip_lists;
mod jail;
mod keys;
mod lifecycle;
mod link_stack;
mod list_maps;
mod listing;
mod local_change;
mod map_usage;
mod metrics;
mod port_rules;
mod prepare;
mod prune;
mod ranges;
mod reads;
mod recovery;
mod settings;
mod snapshot;
mod ssh_ports;
mod status;
mod status_report;
mod subnets;
mod tries;

pub use error::{ApplyError, LocalError, StartError, StopError};
pub use handle::Firewall;
pub use local_change::reaches_this_host;
pub use reads::{BandwidthRow, Connection, GeoPolicy, RuleHits};
pub use settings::Settings;
pub use status::FirewallStatus;

#[cfg(test)]
mod test_support;

//! The host firewall: applies a desired state to the BPF maps and reads the counters, connections and events back.

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

mod apply;
mod background;
mod endpoints;
mod error;
mod events;
mod handle;
mod ip_lists;
mod keys;
mod local_change;
mod map_usage;
mod metrics;
mod port_rules;
mod ranges;
mod reads;
mod settings;
mod snapshot;
mod ssh_ports;
mod status;

pub use background::Background;
pub use error::{ApplyError, LocalError, StartError, StopError};
pub use handle::Firewall;
pub use reads::{BandwidthRow, Connection, GeoPolicy, RuleHits};
pub use settings::Settings;
pub use status::FirewallStatus;

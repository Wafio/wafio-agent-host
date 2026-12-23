//! What the routes read and change. A test answers these in place of the kernel.

use std::sync::Arc;

use wafio_host_firewall::{
    BandwidthRow, Connection, Firewall, FirewallStatus, GeoPolicy, LocalError,
};
use wafio_host_model::{
    RecentPage,
    firewall::{
        AllowlistEntry, BlocklistEntry, FirewallEvent, FirewallMetrics, FullConfig, ListChange,
        ListOutcome, PortPolicyConfig, PortPolicySnapshot,
    },
    trace::{TraceConfig, TraceEvent},
};
use wafio_host_trace::{RecentQuery, TraceRuntime, TraceStats, TraceStatus};

/// A read of the maps, or why it failed.
pub(crate) type Read<T> = Result<T, String>;

fn text<T, E: ToString>(result: Result<T, E>) -> Read<T> {
    result.map_err(|error| error.to_string())
}

/// Every call takes the dataplane lock and walks maps: never on an async task.
pub(crate) trait HostFirewall: Send + Sync + 'static {
    fn running(&self) -> bool;
    fn status(&self) -> FirewallStatus;
    fn metrics(&self) -> Read<FirewallMetrics>;
    fn config(&self) -> Read<FullConfig>;
    fn blocklist(&self, limit: usize) -> Read<Vec<BlocklistEntry>>;
    fn allowlist(&self, limit: usize) -> Read<Vec<AllowlistEntry>>;
    fn egress_blocklist(&self, limit: usize) -> Read<Vec<BlocklistEntry>>;
    fn port_policies(&self) -> Read<PortPolicySnapshot>;
    fn port_policy_config(&self) -> Read<PortPolicyConfig>;
    fn geo_policy(&self) -> Read<GeoPolicy>;
    fn connections(&self, limit: usize) -> Read<Vec<Connection>>;
    fn bandwidth(&self, limit: usize) -> Read<Vec<BandwidthRow>>;
    fn events(&self, after: Option<u64>, limit: usize) -> RecentPage<Arc<FirewallEvent>>;
    fn change(&self, change: ListChange) -> Result<ListOutcome, LocalError>;
}

impl HostFirewall for Firewall {
    /// The API is handed a firewall that started, and that one stops only with the agent. Asking the status instead
    /// would walk the jail on every request.
    fn running(&self) -> bool {
        true
    }

    fn status(&self) -> FirewallStatus {
        Firewall::status(self)
    }

    fn metrics(&self) -> Read<FirewallMetrics> {
        text(Firewall::metrics(self))
    }

    fn config(&self) -> Read<FullConfig> {
        text(Firewall::config(self))
    }

    fn blocklist(&self, limit: usize) -> Read<Vec<BlocklistEntry>> {
        text(Firewall::blocklist(self, limit))
    }

    fn allowlist(&self, limit: usize) -> Read<Vec<AllowlistEntry>> {
        text(Firewall::allowlist(self, limit))
    }

    fn egress_blocklist(&self, limit: usize) -> Read<Vec<BlocklistEntry>> {
        text(Firewall::egress_blocklist(self, limit))
    }

    fn port_policies(&self) -> Read<PortPolicySnapshot> {
        text(Firewall::port_policies(self))
    }

    fn port_policy_config(&self) -> Read<PortPolicyConfig> {
        text(Firewall::port_policies(self).map(|snapshot| snapshot.config))
    }

    fn geo_policy(&self) -> Read<GeoPolicy> {
        text(Firewall::geo_policy(self))
    }

    fn connections(&self, limit: usize) -> Read<Vec<Connection>> {
        text(Firewall::connections(self, limit))
    }

    fn bandwidth(&self, limit: usize) -> Read<Vec<BandwidthRow>> {
        text(Firewall::bandwidth(self, limit))
    }

    fn events(&self, after: Option<u64>, limit: usize) -> RecentPage<Arc<FirewallEvent>> {
        self.recent_events(after, limit)
    }

    fn change(&self, change: ListChange) -> Result<ListOutcome, LocalError> {
        self.change_list(change)
    }
}

/// The reads of the runtime tracer that leave its send queue alone.
pub(crate) trait Tracer: Send + Sync + 'static {
    fn status(&self) -> TraceStatus;
    fn stats(&self) -> TraceStats;
    fn config(&self) -> Read<TraceConfig>;
    fn recent(&self, query: &RecentQuery) -> RecentPage<Arc<TraceEvent>>;
}

impl Tracer for TraceRuntime {
    fn status(&self) -> TraceStatus {
        TraceRuntime::status(self)
    }

    fn stats(&self) -> TraceStats {
        TraceRuntime::stats(self)
    }

    fn config(&self) -> Read<TraceConfig> {
        Ok(TraceRuntime::config(self))
    }

    fn recent(&self, query: &RecentQuery) -> RecentPage<Arc<TraceEvent>> {
        TraceRuntime::recent(self, query)
    }
}

#![allow(
    unused_variables,
    dead_code,
    clippy::ptr_arg,
    reason = "stub: remove with the first real body"
)]

use std::{net::SocketAddr, sync::Arc};

use wafio_host_bpf::{FirewallMaps, FirewallProgram, MapError};
use wafio_host_geo::CountryDb;
use wafio_host_model::{
    RecentPage,
    firewall::{
        AllowlistEntry, ApplyReport, BlocklistEntry, DesiredState, FirewallEvent, FirewallMetrics,
        FirewallSnapshot, FullConfig, ListChange, ListOutcome, PortPolicySnapshot,
    },
};

use crate::{
    ApplyError, Background, BandwidthRow, Connection, FirewallStatus, GeoPolicy, LocalError,
    RuleHits, Settings, StartError, StopError,
};

/// The running firewall. Clones share it.
#[derive(Clone)]
pub struct Firewall {
    inner: Arc<Inner>,
}

struct Inner {
    /// `None` in tests, which drive the maps without a kernel.
    program: Option<FirewallProgram>,
    maps: FirewallMaps,
    settings: Settings,
    geo: Option<CountryDb>,
}

impl Firewall {
    /// Attaches the program, writes [`FullConfig::startup`] and starts the reader and the jobs, which need a tokio runtime.
    pub fn start(
        program: FirewallProgram,
        settings: Settings,
        geo: Option<CountryDb>,
    ) -> Result<(Self, Background), StartError> {
        todo!()
    }

    /// Returns the endpoints pinned.
    pub fn pin_control_plane(
        &self,
        endpoints: &[SocketAddr],
    ) -> Result<Vec<SocketAddr>, ApplyError> {
        todo!()
    }

    /// Ignores `trace_config`. After an error other than a refusal the caller restores its snapshot.
    pub fn apply(&self, state: &DesiredState) -> Result<ApplyReport, ApplyError> {
        todo!()
    }

    pub fn snapshot(&self) -> Result<FirewallSnapshot, MapError> {
        todo!()
    }

    pub fn restore(&self, snapshot: FirewallSnapshot) -> Result<(), ApplyError> {
        todo!()
    }

    pub fn change_list(&self, change: ListChange) -> Result<ListOutcome, LocalError> {
        todo!()
    }

    pub fn config(&self) -> Result<FullConfig, MapError> {
        todo!()
    }

    pub fn blocklist(&self, limit: usize) -> Result<Vec<BlocklistEntry>, MapError> {
        todo!()
    }

    pub fn allowlist(&self, limit: usize) -> Result<Vec<AllowlistEntry>, MapError> {
        todo!()
    }

    pub fn egress_blocklist(&self, limit: usize) -> Result<Vec<BlocklistEntry>, MapError> {
        todo!()
    }

    pub fn port_policies(&self) -> Result<PortPolicySnapshot, MapError> {
        todo!()
    }

    pub fn geo_policy(&self) -> GeoPolicy {
        todo!()
    }

    pub fn status(&self) -> FirewallStatus {
        todo!()
    }

    pub fn metrics(&self) -> Result<FirewallMetrics, MapError> {
        todo!()
    }

    pub fn connections(&self, limit: usize) -> Vec<Connection> {
        todo!()
    }

    pub fn bandwidth(&self, limit: usize) -> Vec<BandwidthRow> {
        todo!()
    }

    pub fn rule_hits(&self) -> RuleHits {
        todo!()
    }

    /// Takes events from the send queue, oldest first.
    pub fn drain_events(&self, limit: usize, out: &mut Vec<FirewallEvent>) {
        todo!()
    }

    /// Leaves the send queue alone. `after` is the `last` of the page before.
    pub fn recent_events(
        &self,
        after: Option<u64>,
        limit: usize,
    ) -> RecentPage<Arc<FirewallEvent>> {
        todo!()
    }

    pub fn pending_events(&self) -> usize {
        todo!()
    }

    /// The names the host info announces, such as `geo_allow`.
    pub fn features(&self) -> Vec<&'static str> {
        todo!()
    }

    /// Empty when no listener of sshd was found.
    pub fn ssh_ports(&self) -> Vec<u16> {
        todo!()
    }

    /// Detaches the programs. Other clones keep their reads until they drop.
    pub fn stop(self, background: Background) -> Result<(), StopError> {
        todo!()
    }
}

#![allow(
    unused_variables,
    dead_code,
    clippy::ptr_arg,
    reason = "stub: remove with the first real body"
)]

use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
};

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
    /// `None` once stopped, and in tests, which drive the maps without a kernel.
    program: Mutex<Option<FirewallProgram>>,
    maps: Mutex<FirewallMaps>,
    settings: Settings,
    geo: Option<CountryDb>,
}

impl Firewall {
    /// Attaches the program, writes [`FullConfig::startup`] and starts the reader and the jobs, which need a tokio
    /// runtime. Call from `spawn_blocking`, never from an async task.
    pub fn start(
        program: FirewallProgram,
        settings: Settings,
        geo: Option<CountryDb>,
    ) -> Result<(Self, Background), StartError> {
        todo!()
    }

    /// A firewall that is not attached and runs no job.
    #[cfg(any(test, feature = "fake"))]
    pub fn from_maps(maps: FirewallMaps, settings: Settings, geo: Option<CountryDb>) -> Self {
        Self {
            inner: Arc::new(Inner {
                program: Mutex::new(None),
                maps: Mutex::new(maps),
                settings,
                geo,
            }),
        }
    }

    /// Returns the endpoints pinned: none when the object lacks the map.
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

    /// Detaches the programs. Other clones keep their reads until they drop. Call from `spawn_blocking`, never from an
    /// async task: it waits for the jobs with `Handle::current().block_on(..)`.
    pub fn stop(self, background: Background) -> Result<(), StopError> {
        todo!()
    }
}

const _: () = {
    const fn shared<T: Send + Sync>() {}
    const fn sent<T: Send>() {}
    shared::<Firewall>();
    sent::<Background>();
};

//! The maps with what was written to them, and what the host says about itself.

use wafio_host_bpf::FirewallMaps;
use wafio_host_model::{
    Timestamp,
    firewall::{FeatureSet, GeoDegraded, HostFacts},
};

use crate::{geo_maps::GeoRecord, jail::JailState, prune::Cursors};

/// Held behind one lock, so that a check and the write it allows see the same maps.
pub(crate) struct Dataplane {
    pub maps: FirewallMaps,
    pub geo: GeoRecord,
    pub geo_degraded: Option<GeoDegraded>,
    /// Port-scoped allowlist entries of the last apply that the objects cannot enforce.
    pub scoped_skipped: usize,
    /// The port of the pinned control plane, 0 before the first pin.
    pub control_plane_port: u16,
    pub jail: JailState,
    pub prune: Cursors,
}

impl Dataplane {
    pub fn new(maps: FirewallMaps) -> Self {
        Self {
            maps,
            geo: GeoRecord::default(),
            geo_degraded: None,
            scoped_skipped: 0,
            control_plane_port: 0,
            jail: JailState::default(),
            prune: Cursors::default(),
        }
    }
}

/// What does not change with a write.
#[derive(Clone, Debug)]
pub(crate) struct Host<'a> {
    pub features: FeatureSet,
    /// Replies of outbound connections are recorded, so a default deny of ingress keeps them.
    pub egress_hook: bool,
    pub interface: &'a str,
    /// The configured port of the control plane, 0 when there is none.
    pub control_plane_port: u16,
    pub ssh_ports: Vec<u16>,
}

impl Host<'_> {
    pub fn facts(&self, dataplane: &Dataplane, now: Timestamp) -> HostFacts {
        HostFacts {
            ssh_ports: self.ssh_ports.clone(),
            ssh_ports_known: !self.ssh_ports.is_empty(),
            features: self.features,
            control_plane_port: match dataplane.control_plane_port {
                0 => self.control_plane_port,
                pinned => pinned,
            },
            control_plane_unpinned: self.control_plane_port != 0
                && dataplane.control_plane_port == 0,
            now,
        }
    }
}

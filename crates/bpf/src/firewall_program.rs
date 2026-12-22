//! The XDP and TC objects: load, attach to one interface, detach.

#![allow(
    unused_variables,
    dead_code,
    reason = "stub: remove with the first real body"
)]

use std::path::Path;

use aya::{
    Ebpf,
    maps::{MapData, ProgramArray},
};

use crate::{AttachError, DetachError, FirewallMaps, LoadError, MapError, MapSizes, PerfReader};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum XdpMode {
    Auto,
    Generic,
    Driver,
    Offload,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TcAttachment {
    Tcx,
    /// Legacy filters, for kernels before 6.6.
    Clsact,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirewallAttachReport {
    pub interface_index: u32,
    pub tc_ingress: TcAttachment,
    pub tc_egress: TcAttachment,
}

/// What the loaded objects can do; objects of an older release lack some maps.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ObjectFeatures {
    /// Both objects let the pinned control plane through before any rule.
    pub lockout_exemptions: bool,
    pub geo_allow: bool,
    pub allowlist_ports: bool,
    pub egress_ipv6: bool,
}

pub struct FirewallProgram {
    xdp: Ebpf,
    tc: Ebpf,
    /// The kernel empties a program array when its last handle closes, so this one lives as long as the program.
    tail_calls: ProgramArray<MapData>,
    features: ObjectFeatures,
}

impl FirewallProgram {
    /// Loads every program before it returns, so a rejected one leaves no maps behind.
    pub fn load(
        xdp: &Path,
        tc: &Path,
        sizes: &MapSizes,
        pin_dir: &Path,
    ) -> Result<Self, LoadError> {
        todo!()
    }

    /// Call from `spawn_blocking`, never from an async task: the netlink requests run on a runtime of their own.
    pub fn attach(
        &mut self,
        interface: &str,
        mode: XdpMode,
    ) -> Result<FirewallAttachReport, AttachError> {
        todo!()
    }

    pub fn take_maps(&mut self) -> Result<FirewallMaps, MapError> {
        todo!()
    }

    pub fn take_events(&mut self) -> Result<PerfReader, MapError> {
        todo!()
    }

    pub fn object_features(&self) -> ObjectFeatures {
        self.features
    }

    /// Call from `spawn_blocking`, as [`attach`](Self::attach).
    pub fn detach(self) -> Result<(), DetachError> {
        todo!()
    }
}

const _: () = {
    const fn sent<T: Send>() {}
    sent::<FirewallProgram>();
};

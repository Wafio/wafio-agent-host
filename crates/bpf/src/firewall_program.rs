//! The XDP and TC objects: load, attach to one interface, detach.

mod connections;
mod legacy;
mod preflight;
mod tc;
mod test_run;

pub(crate) use connections::CONNECTIONS;
#[cfg(test)]
mod tests;
mod xdp;

use std::{
    fmt,
    path::{Path, PathBuf},
};

use aya::{
    Ebpf,
    maps::{MapData, ProgramArray},
    programs::links::FdLink,
};
use rustix::{
    io::Errno,
    net::{
        AddressFamily, SocketFlags, SocketType,
        netdevice::{index_to_name_inlined, name_to_index},
        socket_with,
    },
};

use crate::{
    AttachError, BoxMap, DetachError, DroppedProgram, FirewallMaps, LoadError, MapError, MapSizes,
    PerfReader,
    abi::{ConnKey, ConnVal},
    fdinfo,
    loader::{FirewallObjects, load_firewall, rearm},
};

const EVENTS: &str = "wafio_events";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum XdpMode {
    Auto,
    Generic,
    Driver,
    Offload,
}

/// A place on the interface where the firewall runs a program.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FirewallHook {
    Xdp,
    TcIngress,
    TcEgress,
}

impl FirewallHook {
    const ALL: [Self; 3] = [Self::Xdp, Self::TcIngress, Self::TcEgress];
}

/// The names of log lines and of errors.
impl fmt::Display for FirewallHook {
    fn fmt(&self, to: &mut fmt::Formatter<'_>) -> fmt::Result {
        to.write_str(match self {
            Self::Xdp => "XDP",
            Self::TcIngress => "TC ingress",
            Self::TcEgress => "TC egress",
        })
    }
}

/// What [`FirewallProgram::repair`] did.
#[derive(Debug)]
pub struct HookRepair {
    /// The hooks that hold the program again.
    pub restored: Vec<FirewallHook>,
    pub failures: Vec<AttachError>,
    /// The mode XDP is in now.
    pub xdp_mode: XdpMode,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TcAttachment {
    Tcx,
    /// Legacy filters, for kernels before 6.6.
    Clsact,
}

/// The TC hooks that hold the program of this run.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TcHooks {
    pub ingress: bool,
    pub egress: bool,
}

/// An address family whose tail call is empty: XDP passes all of its packets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnfilteredFamily {
    pub family: &'static str,
    pub program: &'static str,
    pub reason: String,
}

impl fmt::Display for UnfilteredFamily {
    fn fmt(&self, to: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            family,
            program,
            reason,
        } = self;
        write!(
            to,
            "XDP does not filter {family}: {program} is not armed ({reason})"
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirewallAttachReport {
    pub interface_index: u32,
    /// The mode asked for, or `Generic` where `Auto` took it after the driver's refusal.
    pub xdp_mode: XdpMode,
    pub tc_ingress: TcAttachment,
    pub tc_egress: TcAttachment,
    /// Empty when XDP filters both address families.
    pub xdp_unfiltered: Vec<UnfilteredFamily>,
}

/// What the loaded objects can do; objects of an older release lack some maps.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ObjectFeatures {
    /// Both objects let the pinned control plane through before any rule.
    pub lockout_exemptions: bool,
    pub geo_allow: bool,
    pub allowlist_ports: bool,
    pub egress_ipv6: bool,
    /// Both objects apply the choice for protocols other than TCP and UDP, and rules with port 0.
    pub other_protocols: bool,
    /// The TC object can limit the pass to the control plane to the agents.
    pub control_plane_egress: bool,
}

/// Call [`detach`](Self::detach): on kernels without TCX the TC filters outlive a drop.
pub struct FirewallProgram {
    xdp: Ebpf,
    tc: Ebpf,
    /// The kernel empties a program array when its last handle closes, so this one lives as long as the program.
    tail_calls: ProgramArray<MapData>,
    /// The connection table, for [`pin_connections`](Self::pin_connections).
    connections: MapData,
    pin_dir: PathBuf,
    features: ObjectFeatures,
    /// The programs the kernel refused at load, which no slot can take.
    dropped: Vec<DroppedProgram>,
    unfiltered: Vec<UnfilteredFamily>,
    attached: Option<Attached>,
}

/// The XDP link detaches when it drops; legacy TC filters need [`tc::Tc::detach`].
struct Attached {
    interface: String,
    index: u32,
    requested: XdpMode,
    mode: XdpMode,
    xdp: Option<FdLink>,
    tc: tc::Tc,
}

impl Attached {
    fn holds(&self, hook: FirewallHook) -> bool {
        match hook {
            FirewallHook::Xdp => self.xdp.is_some(),
            FirewallHook::TcIngress | FirewallHook::TcEgress => self.tc.holds(hook),
        }
    }

    /// The failure of an attach, or that the interface went away under it.
    fn or_replaced(&self, error: AttachError) -> AttachError {
        if replaced(&self.interface, self.index) {
            AttachError::InterfaceReplaced(Some(error.to_string()))
        } else {
            error
        }
    }
}

impl FirewallProgram {
    /// Loads every program before it returns, so a rejected one leaves no maps behind. `pin_dir` must be on a BPF
    /// filesystem.
    pub fn load(
        xdp: &Path,
        tc: &Path,
        sizes: &MapSizes,
        pin_dir: &Path,
    ) -> Result<Self, LoadError> {
        let FirewallObjects {
            xdp,
            tc,
            tail_calls,
            connections,
            features,
            dropped,
            unfiltered,
        } = load_firewall(xdp, tc, sizes, pin_dir)?;
        Ok(Self {
            xdp,
            tc,
            tail_calls,
            connections,
            pin_dir: pin_dir.to_owned(),
            features,
            dropped,
            unfiltered,
            attached: None,
        })
    }

    /// What [`load`](Self::load) and [`attach`](Self::attach) would fail on, found without loading anything. It makes
    /// the pin directory. Call from `spawn_blocking`.
    pub fn preflight(
        xdp: &Path,
        tc: &Path,
        interface: &str,
        pin_dir: &Path,
    ) -> Result<(), AttachError> {
        preflight::check(xdp, tc, interface, pin_dir).map_err(AttachError::Preflight)
    }

    /// Call from `spawn_blocking`, never from an async task: the netlink requests run on a runtime of their own.
    /// On an error nothing stays attached.
    pub fn attach(
        &mut self,
        interface: &str,
        mode: XdpMode,
    ) -> Result<FirewallAttachReport, AttachError> {
        if self.attached.is_some() {
            return Err(AttachError::Program {
                program: "XDP".to_owned(),
                reason: "already attached".to_owned(),
                errno: None,
            });
        }
        let index = interface_index(interface)?;
        let (xdp, used) = xdp::attach(&mut self.xdp, interface, index, mode)?;
        let mut tc = tc::Tc::new(index);
        let failures = tc.attach_missing(&mut self.tc, &[]);
        let attached = Attached {
            interface: interface.to_owned(),
            index,
            requested: mode,
            mode: used,
            xdp: Some(xdp),
            tc,
        };
        if let Some(error) = most_telling(failures) {
            let error = attached.or_replaced(error);
            if let Err(cleanup) = attached.tc.detach() {
                tracing::warn!("WARN: legacy TC cleanup: {cleanup}");
            }
            return Err(error);
        }
        let report = FirewallAttachReport {
            interface_index: index,
            xdp_mode: used,
            tc_ingress: attached.tc.attachment(FirewallHook::TcIngress),
            tc_egress: attached.tc.attachment(FirewallHook::TcEgress),
            xdp_unfiltered: self.unfiltered.clone(),
        };
        self.attached = Some(attached);
        Ok(report)
    }

    /// Drops what is left of the hooks that were detached from the running firewall and lists the missing ones.
    /// A link that cannot be asked counts as attached. Call from `spawn_blocking`.
    pub fn lost_hooks(&mut self) -> Result<Vec<FirewallHook>, AttachError> {
        let attached = self.attached.as_mut().ok_or(AttachError::NotRunning)?;
        if replaced(&attached.interface, attached.index) {
            return Err(AttachError::InterfaceReplaced(None));
        }
        if attached.xdp.as_ref().is_some_and(detached) {
            attached.xdp = None;
        }
        attached.tc.drop_lost();
        let lost = FirewallHook::ALL.into_iter();
        Ok(lost.filter(|hook| !attached.holds(*hook)).collect())
    }

    /// Puts the lost hooks back, but for those in `skip`, and leaves the others as they are. A program of someone
    /// else on a hook stays: the failure names it. Call from `spawn_blocking`.
    pub fn repair(&mut self, skip: &[FirewallHook]) -> Result<HookRepair, AttachError> {
        let mut missing = self.lost_hooks()?;
        missing.retain(|hook| !skip.contains(hook));
        let attached = self.attached.as_mut().ok_or(AttachError::NotRunning)?;
        let mut failures = Vec::new();
        if missing.contains(&FirewallHook::Xdp) {
            let (interface, index) = (attached.interface.as_str(), attached.index);
            match xdp::attach(&mut self.xdp, interface, index, attached.requested) {
                Ok((link, mode)) => (attached.xdp, attached.mode) = (Some(link), mode),
                Err(error) => failures.push(error),
            }
        }
        let tc = attached.tc.attach_missing(&mut self.tc, skip);
        failures.extend(tc.into_iter().map(|error| attached.or_replaced(error)));
        missing.retain(|hook| attached.holds(*hook));
        Ok(HookRepair {
            restored: missing,
            failures,
            xdp_mode: attached.mode,
        })
    }

    /// Tries the empty tail-call slots again and returns the families that XDP still does not filter.
    pub fn rearm_xdp(&mut self) -> &[UnfilteredFamily] {
        if !self.unfiltered.is_empty() {
            self.unfiltered = rearm(&self.xdp, &mut self.tail_calls, &self.dropped);
        }
        &self.unfiltered
    }

    /// Both are `false` while not attached. A legacy filter is looked up, since anyone may remove it. Call from
    /// `spawn_blocking`: the lookup runs a runtime of its own and would panic in an async task.
    pub fn tc_hooks(&self) -> Result<TcHooks, AttachError> {
        match &self.attached {
            Some(attached) => attached
                .tc
                .hooks()
                .map_err(|error| AttachError::Netlink(error.to_string())),
            None => Ok(TcHooks::default()),
        }
    }

    /// The connection table the last run left pinned in the pin directory, opened read only; `None` without one.
    /// Call before [`pin_connections`](Self::pin_connections), which replaces it.
    pub fn take_earlier_connections(&self) -> Result<Option<BoxMap<ConnKey, ConnVal>>, MapError> {
        connections::earlier(&self.pin_dir)
    }

    /// Leaves the connection table of this program pinned for the next run. A detach keeps the pin.
    pub fn pin_connections(&self) -> Result<(), MapError> {
        connections::pin(&self.connections, &self.pin_dir)
    }

    /// Runs `packet`, an Ethernet frame, through the loaded program of `hook` and returns its verdict. For tests that
    /// compare with the programs; the agent has no use for it.
    #[doc(hidden)]
    pub fn test_run(&self, hook: FirewallHook, packet: &[u8]) -> Result<u32, AttachError> {
        test_run::verdict(&self.xdp, &self.tc, hook, packet)
    }

    pub fn take_maps(&mut self) -> Result<FirewallMaps, MapError> {
        FirewallMaps::take(&mut self.xdp, &mut self.tc)
    }

    pub fn take_events(&mut self) -> Result<PerfReader, MapError> {
        let map = self.xdp.take_map(EVENTS);
        PerfReader::open(map.ok_or(MapError::Missing(EVENTS))?)
    }

    pub fn object_features(&self) -> ObjectFeatures {
        self.features
    }

    /// The pin directory stays, for what the next run takes over. Call from `spawn_blocking`, as
    /// [`attach`](Self::attach).
    pub fn detach(mut self) -> Result<(), DetachError> {
        match self.attached.take() {
            Some(Attached { xdp, tc, .. }) => {
                drop(xdp);
                tc.detach().map_err(DetachError::Netlink)
            }
            None => Ok(()),
        }
    }
}

/// A link the kernel took off its interface. One that cannot be asked counts as attached.
fn detached(link: &FdLink) -> bool {
    link.info()
        .ok()
        .and_then(|info| fdinfo::link_ifindex(info.id()))
        == Some(0)
}

/// The failure that says most about trying again; the others are logged.
fn most_telling(mut failures: Vec<AttachError>) -> Option<AttachError> {
    failures.sort_by_key(|error| (!error.is_transient(), !error.is_lasting()));
    let mut failures = failures.into_iter();
    let first = failures.next();
    failures.for_each(|error| tracing::warn!("{error}"));
    first
}

fn socket() -> Result<std::os::fd::OwnedFd, AttachError> {
    socket_with(
        AddressFamily::INET,
        SocketType::DGRAM,
        SocketFlags::CLOEXEC,
        None,
    )
    .map_err(|error| AttachError::Netlink(format!("socket: {error}")))
}

fn interface_index(name: &str) -> Result<u32, AttachError> {
    name_to_index(socket()?, name).map_err(|_| AttachError::Interface(name.to_owned()))
}

/// Whether the interface of `index` is gone, or `name` is another interface's by now. A renamed interface keeps its
/// index and its hooks. What cannot be asked is no sign of it.
fn replaced(name: &str, index: u32) -> bool {
    let Ok(socket) = socket() else {
        return false;
    };
    let gone = matches!(
        index_to_name_inlined(&socket, index),
        Err(Errno::NODEV | Errno::NXIO)
    );
    gone || name_to_index(&socket, name).is_ok_and(|found| found != index)
}

const _: () = {
    const fn sent<T: Send>() {}
    sent::<FirewallProgram>();
};

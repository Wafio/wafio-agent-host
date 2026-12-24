//! The XDP and TC objects: load, attach to one interface, detach.

mod legacy;
mod tc;
#[cfg(test)]
mod tests;

use std::{
    fmt, fs, io,
    path::{Path, PathBuf},
};

use aya::{
    Ebpf,
    maps::{MapData, ProgramArray},
    programs::{Xdp, links::FdLink, xdp::XdpMode as AyaXdpMode},
};
use rustix::net::{AddressFamily, SocketFlags, SocketType, netdevice::name_to_index, socket_with};

use crate::{
    AttachError, DetachError, FirewallMaps, LoadError, MapError, MapSizes, PerfReader,
    loader::{FirewallObjects, chain, load_firewall, pin_names},
};

const XDP_ENTRY: &str = "wafio_xdp_firewall";
const EVENTS: &str = "wafio_events";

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
    _tail_calls: ProgramArray<MapData>,
    features: ObjectFeatures,
    unfiltered: Vec<UnfilteredFamily>,
    pin_dir: PathBuf,
    attached: Option<Attached>,
}

/// The XDP link detaches when it drops; legacy TC filters need [`tc::Tc::detach`].
struct Attached {
    xdp: FdLink,
    tc: tc::Tc,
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
            features,
            unfiltered,
        } = load_firewall(xdp, tc, sizes, pin_dir)?;
        Ok(Self {
            xdp,
            tc,
            _tail_calls: tail_calls,
            features,
            unfiltered,
            pin_dir: pin_dir.to_owned(),
            attached: None,
        })
    }

    /// Call from `spawn_blocking`, never from an async task: the netlink requests run on a runtime of their own.
    /// On an error nothing stays attached.
    pub fn attach(
        &mut self,
        interface: &str,
        mode: XdpMode,
    ) -> Result<FirewallAttachReport, AttachError> {
        let failed = |reason| AttachError::Program {
            program: XDP_ENTRY.to_owned(),
            reason,
        };
        if self.attached.is_some() {
            return Err(failed("already attached".to_owned()));
        }
        let index = interface_index(interface)?;
        let xdp = attach_xdp(&mut self.xdp, index, mode)
            .map_err(|reason| failed(format!("on {interface}: {reason}")))?;
        let (tc, [tc_ingress, tc_egress]) = tc::attach(&mut self.tc, index)?;
        self.attached = Some(Attached { xdp, tc });
        Ok(FirewallAttachReport {
            interface_index: index,
            tc_ingress,
            tc_egress,
            xdp_unfiltered: self.unfiltered.clone(),
        })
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

    /// Call from `spawn_blocking`, as [`attach`](Self::attach).
    pub fn detach(mut self) -> Result<(), DetachError> {
        let filters = match self.attached.take() {
            Some(Attached { xdp, tc }) => {
                drop(xdp);
                tc.detach()
            }
            None => Ok(()),
        };
        let pins = remove_pin_dir(&self.pin_dir).map_err(|source| DetachError::PinDir {
            path: self.pin_dir.clone(),
            source,
        });
        match filters {
            Ok(()) => pins,
            Err(reason) => {
                if let Err(error) = pins {
                    tracing::warn!("{error}");
                }
                Err(DetachError::Netlink(reason))
            }
        }
    }
}

fn interface_index(name: &str) -> Result<u32, AttachError> {
    let socket = socket_with(
        AddressFamily::INET,
        SocketType::DGRAM,
        SocketFlags::CLOEXEC,
        None,
    )
    .map_err(|error| AttachError::Netlink(format!("socket: {error}")))?;
    name_to_index(&socket, name).map_err(|_| AttachError::Interface(name.to_owned()))
}

fn attach_xdp(object: &mut Ebpf, interface: u32, mode: XdpMode) -> Result<FdLink, String> {
    let program: &mut Xdp = object
        .program_mut(XDP_ENTRY)
        .ok_or("XDP program 'wafio_xdp_firewall' not found in collection")?
        .try_into()
        .map_err(|error| chain(&error))?;
    let mode = match mode {
        XdpMode::Auto => AyaXdpMode::Default,
        XdpMode::Generic => AyaXdpMode::Skb,
        XdpMode::Driver => AyaXdpMode::Driver,
        XdpMode::Offload => AyaXdpMode::Hardware,
    };
    let id = program
        .attach(interface, mode)
        .map_err(|error| chain(&error))?;
    let link = program.take_link(id).map_err(|error| chain(&error))?;
    // aya falls back to a netlink attachment, which would go on filtering after the agent is killed.
    FdLink::try_from(link)
        .map_err(|error| format!("the kernel gave no BPF link: {}", chain(&error)))
}

/// Removes what a load pins under `dir`, then `dir` itself. The path is the operator's, so nothing else under it is
/// removed.
fn remove_pin_dir(dir: &Path) -> io::Result<()> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        let ours = pin_names().any(|pinned| name == pinned);
        if ours && entry.file_type()?.is_file() {
            fs::remove_file(entry.path())?;
        }
    }
    match fs::remove_dir(dir) {
        // A mount point such as /sys/fs/bpf answers busy, whatever it holds.
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::DirectoryNotEmpty | io::ErrorKind::ResourceBusy
            ) =>
        {
            let dir = dir.display();
            tracing::warn!(
                "pin path {dir} is in use or holds what the agent did not put there; left in place"
            );
            Ok(())
        }
        result => result,
    }
}

const _: () = {
    const fn sent<T: Send>() {}
    sent::<FirewallProgram>();
};

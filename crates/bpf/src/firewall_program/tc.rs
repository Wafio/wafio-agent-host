//! The TC programs: a TCX link on each hook, or a legacy filter where the kernel has no TCX.

use std::{io, os::fd::AsFd};

use aya::{
    Ebpf,
    programs::{
        LinkOrder, SchedClassifier,
        links::FdLink,
        tc::{TcAttach, TcAttachType},
    },
};

use super::{
    TcAttachment, TcHooks,
    legacy::{EGRESS, INGRESS, Legacy, Side},
};
use crate::{AttachError, loader::chain, netlink::Netlink};

const HOOKS: [(&str, TcAttachType, Side); 2] = [
    ("wafio_tc_ingress", TcAttachType::Ingress, INGRESS),
    ("wafio_tc_egress", TcAttachType::Egress, EGRESS),
];

/// What holds the TC programs on their hooks.
pub(super) struct Tc {
    interface: u32,
    links: Vec<FdLink>,
    legacy: Legacy,
}

/// Attaches ingress and egress. On an error neither stays attached.
pub(super) fn attach(
    object: &mut Ebpf,
    interface: u32,
) -> Result<(Tc, [TcAttachment; 2]), AttachError> {
    let mut tc = Tc {
        interface,
        links: Vec::new(),
        legacy: Legacy::default(),
    };
    // Opened only where TCX is missing.
    let mut netlink = None;
    let mut attached = [TcAttachment::Tcx; 2];
    for (slot, hook) in attached.iter_mut().zip(HOOKS) {
        match tc.attach_hook(object, hook, &mut netlink) {
            Ok(how) => *slot = how,
            Err(error) => {
                if let Err(cleanup) = tc.detach() {
                    tracing::warn!("WARN: legacy TC cleanup: {cleanup}");
                }
                return Err(error);
            }
        }
    }
    Ok((tc, attached))
}

impl Tc {
    fn attach_hook(
        &mut self,
        object: &mut Ebpf,
        (name, attach_type, side): (&str, TcAttachType, Side),
        netlink: &mut Option<Netlink>,
    ) -> Result<TcAttachment, AttachError> {
        let failed = |reason| AttachError::Program {
            program: name.to_owned(),
            reason,
        };
        let program: &mut SchedClassifier = object
            .program_mut(name)
            .ok_or_else(|| failed("TC program missing".to_owned()))?
            .try_into()
            .map_err(|error| failed(chain(&error)))?;
        let tcx = match attach_tcx(program, self.interface, attach_type) {
            Ok(link) => {
                self.links.push(link);
                return Ok(TcAttachment::Tcx);
            }
            Err(error) => error,
        };
        tracing::info!("TCX {name} unavailable: {tcx}; trying legacy clsact");

        let clsact_failed = |reason: String| failed(format!("TCX: {tcx}; clsact: {reason}"));
        let netlink = match netlink {
            Some(open) => open,
            None => netlink.insert(
                Netlink::open(self.interface).map_err(|error| clsact_failed(error.to_string()))?,
            ),
        };
        let fd = program.fd().map_err(|error| clsact_failed(chain(&error)))?;
        let info = program
            .info()
            .map_err(|error| clsact_failed(chain(&error)))?;
        self.legacy
            .attach(netlink, side, fd.as_fd(), info.id())
            .map_err(clsact_failed)?;
        Ok(TcAttachment::Clsact)
    }

    /// A TCX link holds as long as this run does, so only legacy filters are asked for.
    pub(super) fn hooks(&self) -> io::Result<TcHooks> {
        if self.legacy.is_empty() {
            return Ok(TcHooks {
                ingress: true,
                egress: true,
            });
        }
        self.legacy.hooks(&mut Netlink::open(self.interface)?)
    }

    /// The links detach when they drop; the legacy filters and qdisc are removed over netlink.
    pub(super) fn detach(mut self) -> Result<(), String> {
        self.links.clear();
        if self.legacy.is_empty() {
            return Ok(());
        }
        let mut netlink =
            Netlink::open(self.interface).map_err(|error| format!("open: {error}"))?;
        self.legacy.detach(&mut netlink)
    }
}

fn attach_tcx(
    program: &mut SchedClassifier,
    interface: u32,
    attach_type: TcAttachType,
) -> Result<FdLink, String> {
    let tcx = TcAttach::Tcx {
        attach_type,
        order: LinkOrder::default(),
    };
    let id = program
        .attach(interface, tcx)
        .map_err(|error| chain(&error))?;
    let link = program.take_link(id).map_err(|error| chain(&error))?;
    FdLink::try_from(link).map_err(|error| chain(&error))
}

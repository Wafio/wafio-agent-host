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
    FirewallHook, TcAttachment, TcHooks, detached,
    legacy::{EGRESS, INGRESS, Legacy, Side},
};
use crate::{AttachError, errno_of, loader::chain, netlink::Netlink};

struct Spec {
    hook: FirewallHook,
    program: &'static str,
    attach_type: TcAttachType,
    side: Side,
}

/// Ingress, then egress.
const HOOKS: [Spec; 2] = [
    Spec {
        hook: FirewallHook::TcIngress,
        program: "wafio_tc_ingress",
        attach_type: TcAttachType::Ingress,
        side: INGRESS,
    },
    Spec {
        hook: FirewallHook::TcEgress,
        program: "wafio_tc_egress",
        attach_type: TcAttachType::Egress,
        side: EGRESS,
    },
];

/// The program of a TC hook; the ingress one for [`FirewallHook::Xdp`], which has none.
pub(super) fn program_of(hook: FirewallHook) -> &'static str {
    let spec = HOOKS.iter().find(|spec| spec.hook == hook);
    spec.unwrap_or(&HOOKS[0]).program
}

/// What holds the TC programs on their hooks.
pub(super) struct Tc {
    interface: u32,
    /// By [`HOOKS`].
    links: [Option<FdLink>; 2],
    legacy: Legacy,
}

impl Tc {
    pub(super) fn new(interface: u32) -> Self {
        Self {
            interface,
            links: [None, None],
            legacy: Legacy::default(),
        }
    }

    /// Attaches each hook that holds nothing and is not in `skip`. A hook that fails does not stop the other one.
    pub(super) fn attach_missing(
        &mut self,
        object: &mut Ebpf,
        skip: &[FirewallHook],
    ) -> Vec<AttachError> {
        // Opened only where TCX is missing.
        let mut netlink = None;
        let mut failures = Vec::new();
        for (slot, spec) in HOOKS.iter().enumerate() {
            if self.holds(spec.hook) || skip.contains(&spec.hook) {
                continue;
            }
            if let Err(error) = self.attach_hook(object, slot, &mut netlink) {
                failures.push(error);
            }
        }
        failures
    }

    fn attach_hook(
        &mut self,
        object: &mut Ebpf,
        slot: usize,
        netlink: &mut Option<Netlink>,
    ) -> Result<(), AttachError> {
        let Spec {
            program: name,
            attach_type,
            side,
            ..
        } = HOOKS[slot];
        let failed = |reason, errno| AttachError::Program {
            program: name.to_owned(),
            reason,
            errno,
        };
        let program: &mut SchedClassifier = object
            .program_mut(name)
            .ok_or_else(|| failed("TC program missing".to_owned(), None))?
            .try_into()
            .map_err(|error| failed(chain(&error), None))?;
        let tcx = match attach_tcx(program, self.interface, attach_type) {
            Ok(link) => {
                self.links[slot] = Some(link);
                return Ok(());
            }
            Err(error) => error,
        };
        tracing::info!("TCX {name} unavailable: {tcx}; trying legacy clsact");

        let clsact_failed =
            |reason: String, errno| failed(format!("TCX: {tcx}; clsact: {reason}"), errno);
        let netlink = match netlink {
            Some(open) => open,
            None => netlink.insert(
                Netlink::open(self.interface)
                    .map_err(|error| clsact_failed(error.to_string(), errno_of(&error)))?,
            ),
        };
        let fd = program
            .fd()
            .map_err(|error| clsact_failed(chain(&error), errno_of(&error)))?;
        let info = program
            .info()
            .map_err(|error| clsact_failed(chain(&error), errno_of(&error)))?;
        self.legacy
            .attach(netlink, side, fd.as_fd(), info.id())
            .map_err(|refused| clsact_failed(refused.reason, refused.errno))
    }

    fn slot(hook: FirewallHook) -> Option<usize> {
        HOOKS.iter().position(|spec| spec.hook == hook)
    }

    pub(super) fn holds(&self, hook: FirewallHook) -> bool {
        Self::slot(hook)
            .is_some_and(|slot| self.links[slot].is_some() || self.legacy.has(HOOKS[slot].side))
    }

    /// How the hook is held. A hook without a legacy filter has a TCX link or nothing.
    pub(super) fn attachment(&self, hook: FirewallHook) -> TcAttachment {
        match Self::slot(hook) {
            Some(slot) if self.legacy.has(HOOKS[slot].side) => TcAttachment::Clsact,
            _ => TcAttachment::Tcx,
        }
    }

    /// Drops the links that are off the interface and the records of filters that are gone.
    pub(super) fn drop_lost(&mut self) {
        for link in &mut self.links {
            if link.as_ref().is_some_and(detached) {
                *link = None;
            }
        }
        if !self.legacy.is_empty()
            && let Ok(mut netlink) = Netlink::open(self.interface)
        {
            self.legacy.forget_gone(&mut netlink);
        }
    }

    /// A legacy filter is looked up, since anyone may remove it.
    pub(super) fn hooks(&self) -> io::Result<TcHooks> {
        let legacy = if self.legacy.is_empty() {
            None
        } else {
            Some(self.legacy.hooks(&mut Netlink::open(self.interface)?)?)
        };
        let held = |slot: usize, listed: Option<bool>| match &self.links[slot] {
            Some(link) => !detached(link),
            None => self.legacy.has(HOOKS[slot].side) && listed == Some(true),
        };
        Ok(TcHooks {
            ingress: held(0, legacy.map(|hooks| hooks.ingress)),
            egress: held(1, legacy.map(|hooks| hooks.egress)),
        })
    }

    /// The links detach when they drop; the legacy filters and qdisc are removed over netlink.
    pub(super) fn detach(mut self) -> Result<(), String> {
        self.links = [None, None];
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

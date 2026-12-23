//! The legacy clsact filters of kernels without TCX: which entries are ours, and what a run may remove again. The
//! kernel keeps them after the process that added them ends.

#[cfg(test)]
mod tests;

use std::{io, os::fd::BorrowedFd};

use super::TcHooks;
use crate::netlink::{Clsact, Filter, Hook, NewFilter, Qdisc};

const PRIORITY: u16 = 1;
/// Every filter name of the agent, of any release, starts with it.
const PREFIX: &str = "wafio_";

/// The filter of the agent on one hook.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Side {
    hook: Hook,
    name: &'static str,
    handle: u32,
}

pub(super) const INGRESS: Side = Side {
    hook: Hook::Ingress,
    name: "wafio_ingress",
    handle: 0x5741_4649,
};

pub(super) const EGRESS: Side = Side {
    hook: Hook::Egress,
    name: "wafio_egress",
    handle: 0x5741_464a,
};

impl Side {
    /// Left by a run that did not detach, and in the way of ours.
    fn is_stale(self, filter: &Filter) -> bool {
        filter.handle == self.handle
            && filter
                .name
                .as_deref()
                .is_some_and(|name| name.starts_with(PREFIX))
    }

    fn is_ours(self, filter: &Filter, program_id: u32) -> bool {
        filter.handle == self.handle
            && filter.priority() == PRIORITY
            && filter.name.as_deref() == Some(self.name)
            && filter.program_id == Some(program_id)
    }

    /// The filter this run added, if it is still there unchanged.
    fn find(self, netlink: &mut impl Clsact, program_id: u32) -> io::Result<Option<Filter>> {
        let filters = netlink.filters(self.hook)?;
        Ok(filters
            .into_iter()
            .find(|filter| self.is_ours(filter, program_id)))
    }

    /// A failed listing or removal is left for the add to report.
    fn remove_stale(self, netlink: &mut impl Clsact) {
        let Ok(filters) = netlink.filters(self.hook) else {
            return;
        };
        for filter in filters.iter().filter(|filter| self.is_stale(filter)) {
            let name = filter.name.as_deref().unwrap_or_default();
            match netlink.remove_filter(self.hook, filter) {
                Ok(()) => tracing::info!(
                    "removed stale TC filter {name} left by a run that did not detach"
                ),
                Err(error) => tracing::warn!("remove stale TC filter {name}: {error}"),
            }
        }
    }
}

/// What one run added to an interface.
#[derive(Debug, Default)]
pub(super) struct Legacy {
    /// The hook and the id of the program of each filter.
    added: Vec<(Side, u32)>,
    owns_qdisc: bool,
}

impl Legacy {
    pub(super) fn is_empty(&self) -> bool {
        self.added.is_empty() && !self.owns_qdisc
    }

    pub(super) fn attach(
        &mut self,
        netlink: &mut impl Clsact,
        side: Side,
        program: BorrowedFd<'_>,
        program_id: u32,
    ) -> Result<(), String> {
        self.ensure_qdisc(netlink)?;
        side.remove_stale(netlink);
        let filter = NewFilter {
            name: side.name,
            handle: side.handle,
            priority: PRIORITY,
            program,
        };
        netlink
            .add_filter(side.hook, &filter)
            .map_err(|error| format!("add {} filter: {error}", side.name))?;
        self.added.push((side, program_id));
        match side.find(netlink, program_id) {
            Ok(Some(_)) => Ok(()),
            Ok(None) => Err(format!("{} filter not visible after attach", side.name)),
            Err(error) => Err(format!("list {} filters after attach: {error}", side.name)),
        }
    }

    /// Whether each hook still has the filter of this run. A hook this run added no filter to has a TCX link.
    pub(super) fn hooks(&self, netlink: &mut impl Clsact) -> io::Result<TcHooks> {
        Ok(TcHooks {
            ingress: self.holds(netlink, INGRESS)?,
            egress: self.holds(netlink, EGRESS)?,
        })
    }

    fn holds(&self, netlink: &mut impl Clsact, side: Side) -> io::Result<bool> {
        match self.added.iter().find(|(added, _)| *added == side) {
            Some(&(_, program_id)) => Ok(side.find(netlink, program_id)?.is_some()),
            None => Ok(true),
        }
    }

    fn ensure_qdisc(&mut self, netlink: &mut impl Clsact) -> Result<(), String> {
        match netlink
            .qdisc()
            .map_err(|error| format!("list qdiscs: {error}"))?
        {
            Qdisc::Clsact => Ok(()),
            Qdisc::Other(kind) => Err(format!("existing ingress qdisc {kind:?} prevents clsact")),
            Qdisc::Absent => {
                netlink
                    .add_qdisc()
                    .map_err(|error| format!("add clsact: {error}"))?;
                self.owns_qdisc = true;
                Ok(())
            }
        }
    }

    /// Removes the filters this run added that are still as it added them, and the qdisc when it added that too and
    /// no filter of anyone is left on it.
    pub(super) fn detach(&mut self, netlink: &mut impl Clsact) -> Result<(), String> {
        let mut errors = Vec::new();
        for (side, program_id) in self.added.drain(..) {
            match side.find(netlink, program_id) {
                Ok(Some(filter)) => {
                    if let Err(error) = netlink.remove_filter(side.hook, &filter) {
                        errors.push(format!("remove {}: {error}", side.name));
                    }
                }
                Ok(None) => {}
                Err(error) => errors.push(format!("list {} filters: {error}", side.name)),
            }
        }
        if std::mem::take(&mut self.owns_qdisc)
            && let Err(error) = remove_unused_qdisc(netlink)
        {
            errors.push(error);
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }
}

fn remove_unused_qdisc(netlink: &mut impl Clsact) -> Result<(), String> {
    for hook in [Hook::Ingress, Hook::Egress] {
        let used = netlink
            .has_filters(hook)
            .map_err(|error| format!("list filters: {error}"))?;
        if used {
            return Ok(());
        }
    }
    netlink
        .remove_qdisc()
        .map_err(|error| format!("remove owned clsact: {error}"))
}

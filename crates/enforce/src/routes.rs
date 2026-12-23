//! Tells the kernel which events take the ring of kill candidates.

use std::collections::{BTreeMap, BTreeSet};

use tracing::warn;
use wafio_host_bpf::abi::{TracePriorityCtl, TracePriorityRule};
use wafio_host_bpf::{BoxMap, MapError};
use wafio_host_model::trace::{Action, EVENT_KINDS, EnforcementPolicy, KeepNames, Severity};

use crate::names::{name_hash, open_names};

/// The maps that are written from the policies besides the rules the kernel enforces.
pub(crate) struct RouteMaps {
    pub rules: Option<BoxMap<u32, TracePriorityRule>>,
    pub ctl: Option<BoxMap<u32, TracePriorityCtl>>,
    pub names: Option<BoxMap<u64, u8>>,
    pub keep: Option<BoxMap<u64, u8>>,
}

/// The lowest level at which each event kind can still end in a kill.
fn candidates<'a>(
    policies: impl Iterator<Item = &'a EnforcementPolicy>,
) -> BTreeMap<u32, Severity> {
    let mut routes = BTreeMap::new();
    for policy in policies.filter(|p| p.enabled && p.parsed_action() == Action::Kill) {
        let addressed = !policy.match_dest_ip.trim().is_empty();
        let level = policy.parsed_min_severity();
        for kind in &EVENT_KINDS {
            let selected = policy.event_types.is_empty()
                || policy
                    .event_types
                    .iter()
                    .any(|name| name.trim().eq_ignore_ascii_case(kind.name));
            // Only these two carry a destination.
            if !selected || (addressed && !matches!(kind.name, "connect" | "sendto")) {
                continue;
            }
            let lowest = routes.entry(kind.id).or_insert(level);
            *lowest = level.min(*lowest);
        }
    }
    routes
}

impl RouteMaps {
    /// Best effort: a failed write costs an event its way to the faster ring or lets the kernel shed it, and undoes no
    /// policy.
    pub(crate) fn write<'a>(
        &mut self,
        policies: impl Iterator<Item = &'a EnforcementPolicy> + Clone,
        keep: &KeepNames,
        priority_ring: bool,
    ) {
        self.write_keep_names(keep);
        if priority_ring {
            self.write_candidates(&candidates(policies.clone()), &open_names(policies));
        }
    }

    fn write_keep_names(&mut self, keep: &KeepNames) {
        let Some(map) = self.keep.as_mut() else {
            return;
        };
        let mut wanted = BTreeMap::new();
        for (name, bits) in keep.iter() {
            *wanted.entry(name_hash(name)).or_insert(0) |= bits;
        }
        if let Err(error) = remove_others(map, |key| wanted.contains_key(key)) {
            warn!("trace shed exemptions: remove name: {error}");
        }
        let failed = wanted
            .iter()
            .filter(|(key, bits)| map.insert(key, bits).is_err())
            .count();
        if failed > 0 {
            warn!(
                "trace shed exemptions: {failed} of {} names not written (map full?): those opens may be shed under \
                 ring pressure",
                wanted.len()
            );
        }
    }

    fn write_candidates(&mut self, routes: &BTreeMap<u32, Severity>, open: &BTreeSet<String>) {
        let (Some(rules), Some(ctl), Some(names)) =
            (self.rules.as_mut(), self.ctl.as_mut(), self.names.as_mut())
        else {
            return;
        };
        for kind in &EVENT_KINDS {
            let rule = routes
                .get(&kind.id)
                .map_or_else(TracePriorityRule::default, |level| TracePriorityRule {
                    enabled: 1,
                    min_severity: level.number(),
                });
            if let Err(error) = rules.insert(&kind.id, &rule) {
                warn!(
                    "kill-candidate routing: write type {}: {error} (candidates of that type use the shared ring)",
                    kind.id
                );
                return;
            }
        }
        let wanted: BTreeSet<u64> = open.iter().map(|name| name_hash(name)).collect();
        if let Err(error) = remove_others(names, |key| wanted.contains(key)) {
            warn!("kill-candidate routing: remove openat name: {error}");
        }
        let mut written = 0;
        for key in &wanted {
            match names.insert(key, &1) {
                Ok(()) => written += 1,
                Err(error) => warn!(
                    "kill-candidate routing: openat name: {error} (map full: those opens use the shared ring below \
                     the policy severity)"
                ),
            }
        }
        // The kernel routes nothing to the ring of candidates before this says that the agent reads it.
        let attached = TracePriorityCtl {
            attached: 1,
            open_names: written,
        };
        if let Err(error) = ctl.insert(&0, &attached) {
            warn!(
                "kill-candidate routing: attach flag: {error} (kill candidates stay on the shared ring)"
            );
        }
    }
}

/// Removes the entries whose key `keep` does not take.
pub(crate) fn remove_others<K: Clone, V>(
    map: &mut BoxMap<K, V>,
    keep: impl Fn(&K) -> bool,
) -> Result<(), MapError> {
    let mut stale = Vec::new();
    map.for_each(&mut |key, _| {
        if !keep(key) {
            stale.push(key.clone());
        }
    })?;
    for key in &stale {
        map.remove(key)?;
    }
    Ok(())
}

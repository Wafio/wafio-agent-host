//! The restore of the saved state at a start, and its second apply once the control plane is pinned.

use std::net::SocketAddr;

use tracing::{info, warn};
use wafio_host_model::{Refusal, firewall::ApplyReport};

use crate::{
    Bundles, PolicyOrigin, PolicySource, RestoreOutcome,
    bundles::State,
    record::{MAX_ENDPOINTS, Record},
    relax::relax_for_dns,
    sections,
};

impl Bundles {
    /// Pins the control plane first: the saved endpoints, then those of `control_plane` that are not among them.
    pub fn restore_last_good(&self, control_plane: &[SocketAddr]) -> RestoreOutcome {
        let mut state = self.lock();
        let (record, path) = match self.inner.last_good.load() {
            Ok(Some(found)) => found,
            Ok(None) => return RestoreOutcome::Nothing,
            Err(errors) => {
                let errors: Vec<String> = errors.iter().map(ToString::to_string).collect();
                let reason = errors.join("\n");
                warn!("[ebpf-grpc] last good firewall policy unreadable: {reason}");
                return RestoreOutcome::Failed(reason);
            }
        };
        // The resolver's answer has proved nothing yet, so it never takes the place of the saved endpoints.
        let known = record.endpoints();
        state.verified.clone_from(&known);
        let mut wanted = known.clone();
        wanted.extend(control_plane.iter().filter(|found| !known.contains(found)));
        wanted.truncate(MAX_ENDPOINTS);
        let pinned = self.pin(&mut state, &wanted);
        if !known.is_empty() && !pinned.is_empty() {
            info!(
                "[ebpf-grpc] control-plane pass-through seeded from the saved policy: {pinned:?}"
            );
        }
        let saved = record.state.get();
        let relaxed = pinned.is_empty().then(|| relax_for_dns(saved)).flatten();
        let path = path.display();
        if let Err(refusal) = self.apply_saved(relaxed.as_deref().unwrap_or(saved)) {
            warn!("[ebpf-grpc] last good firewall policy ({path}) not restored: {refusal}");
            return RestoreOutcome::Failed(refusal.to_string());
        }
        state.relaxed = relaxed.is_some();
        state.source = saved_source(&record, state.relaxed);
        info!(
            "[ebpf-grpc] last good firewall policy restored from {path} (generation {}, dns_relaxed={})",
            record.generation, state.relaxed
        );
        if state.relaxed {
            RestoreOutcome::Relaxed
        } else {
            RestoreOutcome::Restored
        }
    }

    pub(crate) fn reapply(&self, state: &mut State) {
        state.relaxed = false;
        let record = match self.inner.last_good.load() {
            Ok(Some((record, _))) => record,
            Ok(None) => return,
            Err(errors) => {
                // Still relaxed: the next pin reads the record again.
                state.relaxed = true;
                let reason: Vec<String> = errors.iter().map(ToString::to_string).collect();
                let reason = reason.join("\n");
                warn!("[ebpf-grpc] saved firewall policy not re-applied after pinning: {reason}");
                return;
            }
        };
        if let Err(refusal) = self.apply_saved(record.state.get()) {
            // Still relaxed: the next pin tries again.
            state.relaxed = true;
            warn!("[ebpf-grpc] saved firewall policy not re-applied after pinning: {refusal}");
            return;
        }
        if state.source.source == PolicyOrigin::Saved {
            state.source = saved_source(&record, false);
        }
        info!("[ebpf-grpc] saved firewall policy re-applied without the DNS relaxation");
    }

    /// A saved state passes the same checks and rollback as a pushed one, and is not saved again.
    fn apply_saved(&self, text: &str) -> Result<ApplyReport, Refusal> {
        let desired = sections::parse_state(text)?;
        self.inner.targets.apply(Some(&desired), None)
    }
}

fn saved_source(record: &Record, dns_relaxed: bool) -> PolicySource {
    let generation = match record.generation {
        0 => String::new(),
        generation => generation.to_string(),
    };
    PolicySource {
        source: PolicyOrigin::Saved,
        generation,
        saved_at: (!record.saved_at.is_zero()).then_some(record.saved_at),
        dns_relaxed,
    }
}

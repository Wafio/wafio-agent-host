#![allow(
    unused_variables,
    dead_code,
    reason = "stub: remove with the first real body"
)]

use std::{net::SocketAddr, sync::Arc};

use wafio_host_model::{Refusal, firewall::ApplyReport};

use crate::{FirewallTarget, LastGood, PolicySource, PolicyTarget, TraceConfigTarget};

/// One bundle is applied at a time. Clones share the state.
#[derive(Clone)]
pub struct Bundles {
    inner: Arc<Inner>,
}

struct Inner {
    firewall: Arc<dyn FirewallTarget>,
    trace: Arc<dyn TraceConfigTarget>,
    policies: Arc<dyn PolicyTarget>,
    last_good: LastGood,
}

/// What became of the state saved by the run before.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RestoreOutcome {
    /// No state file: the start-up config stays.
    Nothing,
    Restored,
    /// Restored with the path to the control plane opened, because its endpoints could not be pinned.
    Relaxed,
    /// The start-up config stays in force.
    Failed(String),
}

impl Bundles {
    pub fn new(
        firewall: Arc<dyn FirewallTarget>,
        trace: Arc<dyn TraceConfigTarget>,
        policies: Arc<dyn PolicyTarget>,
        last_good: LastGood,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                firewall,
                trace,
                policies,
                last_good,
            }),
        }
    }

    /// Parses and checks every section first. Then applies the firewall, whose refusal comes before any write, then the
    /// trace config, then the policies.
    pub fn apply(&self, generation: i64, body: &[u8]) -> Result<ApplyReport, Refusal> {
        todo!()
    }

    /// Pins the control plane first; without `control_plane` it uses the saved endpoints.
    pub fn restore_last_good(&self, control_plane: &[SocketAddr]) -> RestoreOutcome {
        todo!()
    }

    /// Pins through the firewall, keeps the endpoints for the next save, rewrites the saved record when they changed, then
    /// applies a relaxed state as it was saved. An empty list changes nothing and returns the ones pinned before, and so
    /// does a failed write. Returns none when the firewall does not run or its object lacks the map.
    pub fn pin_control_plane(&self, endpoints: &[SocketAddr]) -> Vec<SocketAddr> {
        todo!()
    }

    pub fn policy_source(&self) -> PolicySource {
        todo!()
    }
}

const _: () = {
    const fn shared<T: Send + Sync>() {}
    shared::<Bundles>();
};

//! The one owner of what is applied: live bundles, and the control plane endpoints saved with them.

use std::{
    net::SocketAddr,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::SystemTime,
};

use tracing::warn;
use wafio_host_model::{Refusal, Timestamp, firewall::ApplyReport};

use crate::{
    FirewallTarget, LastGood, PolicyOrigin, PolicySource, PolicyTarget, TargetError,
    TraceConfigTarget, generations::Generations, record::Record, sections, transaction::Targets,
};

/// One bundle is applied at a time. Clones share the state.
#[derive(Clone)]
pub struct Bundles {
    pub(crate) inner: Arc<Inner>,
}

pub(crate) struct Inner {
    pub targets: Targets,
    pub last_good: LastGood,
    /// Held over every write, so a bundle, a restore and a reapply never run into each other.
    state: Mutex<State>,
}

#[derive(Default)]
pub(crate) struct State {
    generations: Generations,
    /// The control plane endpoints pinned last.
    pub pinned: Vec<SocketAddr>,
    /// The endpoints that completed a handshake, saved with each record.
    pub verified: Vec<SocketAddr>,
    /// The saved state runs with DNS allowed out until the control plane is pinned.
    pub relaxed: bool,
    pub source: PolicySource,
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
        let targets = Targets {
            firewall,
            trace,
            policies,
        };
        Self {
            inner: Arc::new(Inner {
                targets,
                last_good,
                state: Mutex::default(),
            }),
        }
    }

    pub(crate) fn lock(&self) -> MutexGuard<'_, State> {
        let state = self.inner.state.lock();
        state.unwrap_or_else(PoisonError::into_inner)
    }

    /// Parses and checks every section first. Then applies the firewall, whose refusal comes before any write, then the
    /// trace config, then the policies.
    pub fn apply(&self, generation: i64, body: &[u8]) -> Result<ApplyReport, Refusal> {
        let sections = sections::split(body)?;
        let mut state = self.lock();
        if !state.generations.admit(generation, &sections)? {
            return Ok(ApplyReport::default());
        }
        let checked = sections::check(&sections)?;
        let desired = checked.state.as_ref().map(|(desired, _)| desired);
        let report = self.inner.targets.apply(desired, checked.policies)?;
        if let Some((_, sent)) = checked.state {
            self.save(generation, &state.verified, sent);
            // A push replaces a relaxed restore.
            state.relaxed = false;
            state.source = PolicySource {
                source: PolicyOrigin::Live,
                generation: generation.to_string(),
                ..PolicySource::default()
            };
        }
        state.generations.record(generation, &sections);
        Ok(report)
    }

    fn save(&self, generation: i64, verified: &[SocketAddr], sent: &str) {
        let now = Timestamp::from(SystemTime::now());
        match Record::new(generation, now, verified, sent) {
            Ok(record) => self.inner.last_good.save(&record),
            Err(error) => warn!("[ebpf-grpc] last good firewall policy not saved: {error}"),
        }
    }

    /// Pins through the firewall, then applies a relaxed state as it was saved. An empty list changes nothing and returns
    /// the ones pinned before, and so does a failed write. Returns none when the firewall does not run or its object lacks
    /// the map.
    pub fn pin_control_plane(&self, endpoints: &[SocketAddr]) -> Vec<SocketAddr> {
        let mut state = self.lock();
        let pinned = self.pin(&mut state, endpoints);
        if !pinned.is_empty() && state.relaxed {
            self.reapply(&mut state);
        }
        pinned
    }

    pub(crate) fn pin(&self, state: &mut State, endpoints: &[SocketAddr]) -> Vec<SocketAddr> {
        if endpoints.is_empty() {
            return state.pinned.clone();
        }
        match self.inner.targets.firewall.pin_control_plane(endpoints) {
            Ok(pinned) => {
                if !pinned.is_empty() {
                    state.pinned.clone_from(&pinned);
                }
                pinned
            }
            Err(TargetError::NotRunning(_)) => Vec::new(),
            Err(error) => {
                warn!("[ebpf-grpc] control-plane pass-through: {error}");
                state.pinned.clone()
            }
        }
    }

    /// Saves the control plane's addresses for the next start, the one it answered on first. Returns those saved; empty
    /// input returns those saved before.
    pub fn save_control_plane(&self, verified: &[SocketAddr]) -> Vec<SocketAddr> {
        let mut state = self.lock();
        if !verified.is_empty() {
            state.verified = verified.to_vec();
            self.inner.last_good.update_endpoints(verified);
        }
        state.verified.clone()
    }

    pub fn policy_source(&self) -> PolicySource {
        self.lock().source.clone()
    }
}

const _: () = {
    const fn shared<T: Send + Sync>() {}
    shared::<Bundles>();
};

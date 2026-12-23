//! Acts on kill chains: arms the last step in the kernel and kills when a chain completes.

use std::sync::atomic::Ordering;
use std::time::{Instant, SystemTime};

use tracing::warn;
use wafio_host_model::Timestamp;
use wafio_host_model::trace::{Action, EnforcementMode, Severity, TraceEvent};
use wafio_host_protect::{ProcessRef, start_ticks};
use wafio_host_trace_rules::{ArmRequest, ChainStep, Entity, EntityKey};

use crate::Enforcer;
use crate::enforcer::lock;
use crate::log::Labels;
use crate::lsm::{Holder, NETWORK_HOOKS, Wish, hook_of};

/// What the kernel can hold an arm for. The root cgroup is left out: its arm would reach every process of a host
/// with cgroup v1.
fn holder(entity: Entity) -> Option<Holder> {
    match entity {
        Entity::Process { pid, start_ns } => (pid > 1 && start_ns != 0).then(|| Holder::Task {
            pid,
            start_ticks: start_ticks(start_ns),
        }),
        Entity::Cgroup(id) => (id > 1).then_some(Holder::Cgroup(id)),
    }
}

impl Enforcer {
    /// Arms, disarms, and kills for a completed chain. A kill sets the action fields of the event.
    ///
    /// Call it after [`Self::on_event`] with the same event. Steps must arrive in the order the tracker produced them,
    /// also with two ring threads: an arm applied after its completion or disarm denies for its whole window.
    pub fn on_chain_steps(&self, steps: &[ChainStep], event: &mut TraceEvent) {
        let mut completed = None;
        let mut step_denied = false;
        if let Some(lsm) = self.inner.lsm.as_ref().filter(|_| !steps.is_empty()) {
            lock(lsm).keep_on();
        }
        for step in steps {
            match step {
                ChainStep::Arm(request) => self.arm(request, event),
                ChainStep::Disarm(key) => self.disarm(key),
                ChainStep::Complete(completion) => {
                    step_denied |= self.release(&completion.key, event);
                    completed.get_or_insert(&completion.label);
                }
            }
        }
        // A policy may have killed the process for this event already.
        if let Some(label) = completed.filter(|_| event.action != Action::Kill) {
            self.kill_for_chain(label, step_denied, event);
        }
    }

    fn kill_for_chain(&self, label: &str, step_denied: bool, event: &mut TraceEvent) {
        event.action = Action::Kill;
        event.policy_id = 0;
        let labels = Labels {
            policy_name: format!("Correlation: {label}"),
            ..Labels::default()
        };
        // The row shows the event as critical, as the control plane stores the one that completes a chain.
        let shown = TraceEvent {
            severity: Severity::Critical,
            ..event.clone()
        };
        let entry = labels.entry(0, Action::Kill, EnforcementMode::Correlation, shown);
        lock(&self.inner.log).push(entry, Some(Instant::now()), step_denied);
        self.inner.chain_kills.fetch_add(1, Ordering::Relaxed);
        self.kill(event);
    }

    fn arm(&self, request: &ArmRequest, event: &TraceEvent) {
        // Without BPF-LSM the chain still kills when it completes.
        let Some(lsm) = &self.inner.lsm else {
            return;
        };
        let Some(holder) = holder(request.key.entity) else {
            return;
        };
        // A protected process is never killed, so its steps are never denied either.
        if let Entity::Process { pid, start_ns } = request.key.entity {
            let process = ProcessRef {
                pid,
                start_ns,
                comm: &event.comm,
            };
            if self.inner.protect.protects(process).is_some() {
                return;
            }
        }
        // The window runs from the event, not from when the agent read it.
        let age = Timestamp::from(SystemTime::now()).saturating_since(event.timestamp);
        let within = request.within.saturating_sub(age);
        let hooks = (request.event_names.iter())
            .filter_map(|name| hook_of(name))
            .fold(0, |mask, hook| mask | 1 << hook);
        // Only the network hooks can be narrowed to public destinations.
        let too_wide = request.public_only && hooks & !NETWORK_HOOKS != 0;
        if within.is_zero() || hooks == 0 || too_wide {
            return;
        }
        let chain = &request.key.chain_id;
        let wish = Wish {
            holder,
            chain,
            hooks,
            public_only: request.public_only,
            within_ns: u64::try_from(within.as_nanos()).unwrap_or(u64::MAX),
        };
        match lock(lsm).arm(&wish) {
            Ok(()) => {
                self.inner.chain_arms.fetch_add(1, Ordering::Relaxed);
            }
            Err(error) => {
                warn!("correlation chain {chain}: arm of its last step failed: {error}");
            }
        }
    }

    fn disarm(&self, key: &EntityKey) {
        let (Some(lsm), Some(holder)) = (&self.inner.lsm, holder(key.entity)) else {
            return;
        };
        if let Err(error) = lock(lsm).disarm(holder, &key.chain_id) {
            warn!(
                "correlation chain {}: removing an arm failed: {error}",
                key.chain_id
            );
        }
    }

    /// `true` when BPF-LSM refused the step of `event`.
    fn release(&self, key: &EntityKey, event: &TraceEvent) -> bool {
        let (Some(lsm), Some(holder)) = (&self.inner.lsm, holder(key.entity)) else {
            return false;
        };
        let (denied, result) =
            lock(lsm).release(holder, &key.chain_id, event.name, event.monotonic_ns);
        if let Err(error) = result {
            warn!(
                "correlation chain {}: ending an arm failed: {error}",
                key.chain_id
            );
        }
        denied
    }

    /// Drops every arm; for a new set of chains.
    pub fn clear_arms(&self) {
        if let Some(lsm) = &self.inner.lsm
            && let Err(error) = lock(lsm).clear_arms()
        {
            warn!("BPF-LSM: remove the arms: {error}");
        }
    }

    /// Whether the kernel can deny the last step of a chain.
    pub fn can_arm(&self) -> bool {
        self.inner.lsm.is_some()
    }
}

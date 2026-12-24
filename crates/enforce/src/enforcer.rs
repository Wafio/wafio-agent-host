use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::Instant;

use tracing::{info, warn};
use wafio_host_bpf::abi::TraceEnforceRule;
use wafio_host_bpf::{BoxMap, EnforceMaps, LsmMaps};
use wafio_host_model::trace::{
    Action, EnforcementEntry, EnforcementMode, EnforcementPolicy, KeepNames, Observed, PolicyError,
    PolicyHits, SignalOutcome, TraceEvent, check_policy,
};
use wafio_host_protect::ProtectedSet;

use crate::checks::Checks;
use crate::deferred::Deferred;
use crate::kernel_rules::{self, Rules};
use crate::kill::Refusals;
use crate::log::{Labels, Log};
use crate::lsm::Lsm;
use crate::matcher::{ALERT_ONLY, Matcher, Rule};
use crate::names;
use crate::routes::RouteMaps;
use crate::{EnforceSettings, EnforceStatus, ReplaceError, ReplaceReport, Signals};

/// Clones share the policies and the log.
#[derive(Clone)]
pub struct Enforcer {
    pub(crate) inner: Arc<Inner>,
}

/// Locks are taken in the order of the fields.
pub(crate) struct Inner {
    /// Also makes one replacement of the policies wait for another.
    kernel: Mutex<Kernel>,
    policies: RwLock<Policies>,
    pub deferred: Mutex<Deferred>,
    pub lsm: Option<Mutex<Lsm>>,
    pub log: Mutex<Log>,
    pub refusals: Mutex<Refusals>,
    /// Events of kills that ended after they were stored as requested.
    pub late: Mutex<Vec<TraceEvent>>,
    pub checks: Checks,
    pub protect: ProtectedSet,
    pub signals: Arc<dyn Signals>,
    pub settings: EnforceSettings,
    /// Fixed by the object, and kept here so that the status does not wait for the kernel lock.
    kernel_enforces: bool,
    pub chain_kills: AtomicU64,
    pub chain_arms: AtomicU64,
}

struct Kernel {
    rules: BoxMap<u32, TraceEnforceRule>,
    written: Rules,
    routes: RouteMaps,
}

#[derive(Default)]
struct Policies {
    matcher: Matcher,
    keep_names: Arc<KeepNames>,
}

/// A panic elsewhere must not stop enforcement, and every change under these locks is complete on its own.
pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Checks each policy and settles who enforces it; the result is in ascending order of the ids.
pub(crate) fn accept(
    policies: Vec<EnforcementPolicy>,
) -> Result<Vec<EnforcementPolicy>, ReplaceError> {
    let mut by_id = BTreeMap::new();
    for mut policy in policies {
        let id = policy.id;
        let invalid = |source| ReplaceError::Invalid { id, source };
        check_policy(&policy).map_err(invalid)?;
        // A list without a mode comes from a control plane that wrote its terms for substring matching.
        if policy.match_comm_mode.is_empty() {
            policy.match_comm_mode = "substring".into();
        }
        if id == 0 || id == u32::MAX {
            return Err(invalid(PolicyError(
                "invalid policy identity or name".into(),
            )));
        }
        policy.resolve_enforcement_mode();
        if by_id.insert(id, policy).is_some() {
            return Err(ReplaceError::Duplicate(id));
        }
    }
    Ok(by_id.into_values().collect())
}

impl Enforcer {
    pub fn new(
        maps: EnforceMaps,
        lsm: Option<LsmMaps>,
        protect: ProtectedSet,
        signals: Arc<dyn Signals>,
        settings: EnforceSettings,
    ) -> Self {
        let kernel_enforces = maps.rules.capacity() > 0;
        let kernel = Kernel {
            rules: maps.rules,
            written: Rules::new(),
            routes: RouteMaps {
                rules: maps.priority_rules,
                ctl: maps.priority_ctl,
                names: maps.priority_names,
                keep: maps.keep_names,
            },
        };
        let lsm = lsm.map(|maps| Mutex::new(Lsm::new(maps, settings.agent_pid)));
        let enforcer = Self {
            inner: Arc::new(Inner {
                kernel: Mutex::new(kernel),
                policies: RwLock::default(),
                deferred: Mutex::new(Deferred::new(maps.deferred)),
                lsm,
                log: Mutex::default(),
                refusals: Mutex::default(),
                late: Mutex::default(),
                checks: Checks::default(),
                protect,
                signals,
                settings,
                kernel_enforces,
                chain_kills: AtomicU64::new(0),
                chain_arms: AtomicU64::new(0),
            }),
        };
        // The kernel keeps the built-in names and reads the ring of candidates also before the first policy.
        if let Err(error) = enforcer.replace_policies(Vec::new()) {
            warn!("trace enforcement: {error}");
        }
        enforcer
    }

    fn read(&self) -> RwLockReadGuard<'_, Policies> {
        self.inner
            .policies
            .read()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&self) -> RwLockWriteGuard<'_, Policies> {
        self.inner
            .policies
            .write()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Also writes the kernel's rules, the ring routes and the names it keeps. A refused list changes nothing.
    pub fn replace_policies(
        &self,
        policies: Vec<EnforcementPolicy>,
    ) -> Result<ReplaceReport, ReplaceError> {
        let mut next = accept(policies)?;
        let mut kernel = lock(&self.inner.kernel);
        let kernel = &mut *kernel;
        let kernel_rules = {
            // Held over the write of the rules, so no event of a new rule is matched against the old policies.
            let mut current = self.write();
            for policy in &mut next {
                if let Some(old) = current.matcher.rule(policy.id) {
                    policy.hit_count = old.hits();
                }
            }
            let rules = kernel_rules::choose(&mut next, kernel.rules.capacity() > 0);
            if let Err(error) = kernel_rules::write(&mut kernel.rules, &rules) {
                if let Err(rollback) = kernel_rules::write(&mut kernel.rules, &kernel.written) {
                    warn!("restore the kernel rules: {rollback}");
                }
                return Err(error.into());
            }
            kernel.written = rules;
            current.keep_names = Arc::new(names::keep_names(next.iter()));
            current.matcher = Matcher::new(next);
            kernel.written.len()
        };
        let current = self.read();
        let installed = current.matcher.rules().iter().map(Rule::policy);
        let mut lsm_policies = 0;
        if let Some(lsm) = &self.inner.lsm {
            let mut lsm = lock(lsm);
            lsm.set_policies(installed.clone());
            lsm_policies = lsm.active().len();
        }
        let priority_ring = self.inner.settings.priority_ring;
        kernel
            .routes
            .write(installed, &current.keep_names, priority_ring);
        Ok(ReplaceReport {
            policies: current.matcher.rules().len(),
            kernel_rules,
            lsm_policies,
        })
    }

    /// In ascending order of their ids.
    pub fn policies(&self) -> Vec<EnforcementPolicy> {
        let current = self.read();
        let rules = current.matcher.rules().iter();
        rules
            .map(|rule| EnforcementPolicy {
                hit_count: rule.hits(),
                ..rule.policy().clone()
            })
            .collect()
    }

    pub fn policy_hits(&self) -> Vec<PolicyHits> {
        let current = self.read();
        let rules = current.matcher.rules().iter();
        rules
            .map(|rule| PolicyHits {
                policy_id: rule.id(),
                hit_count: rule.hits(),
            })
            .collect()
    }

    pub fn keep_names(&self) -> Arc<KeepNames> {
        Arc::clone(&self.read().keep_names)
    }

    /// What a row says about the policy `id` as it is now.
    pub(crate) fn labels(&self, id: u32) -> Labels {
        let current = self.read();
        current
            .matcher
            .rule(id)
            .map_or_else(Labels::default, |rule| Labels::of(rule.policy()))
    }

    /// Records what the kernel did, matches the policies against what they see of the event and kills at once. Sets the
    /// action fields of the event.
    pub fn on_event(&self, observed: &mut Observed) {
        if observed.event.action != Action::Monitor {
            self.record_kernel_action(&observed.event);
        }
        if observed.event.action == Action::Kill {
            return;
        }
        let (policy_id, action, alert_only, labels) = {
            let Some(seen) = observed.standard() else {
                return;
            };
            let current = self.read();
            let verdict = current.matcher.evaluate(seen);
            let Some(rule) = verdict.rule else {
                return;
            };
            let labels = Labels::of(rule.policy());
            (rule.id(), verdict.action, verdict.alert_only, labels)
        };
        let event = &mut observed.event;
        let awaiting = (action == Action::Kill).then(Instant::now);
        let mut entry = labels.entry(policy_id, action, EnforcementMode::Userspace, event.clone());
        if alert_only {
            entry.failure_reason = ALERT_ONLY.to_owned();
        }
        lock(&self.inner.log).push(entry, awaiting, false);
        event.action = action;
        event.policy_id = policy_id;
        match action {
            Action::Kill => self.kill(event),
            Action::Simulate => info!(
                "simulate (dry-run) pid={} policy={policy_id} would have been killed/alerted",
                event.pid
            ),
            Action::Alert | Action::Monitor => {}
        }
    }

    fn record_kernel_action(&self, event: &TraceEvent) {
        let labels = match self.read().matcher.rule(event.policy_id) {
            Some(rule) => {
                rule.count_hit();
                Labels::of(rule.policy())
            }
            None => Labels::default(),
        };
        let mode = EnforcementMode::Kernel;
        let mut entry = labels.entry(event.policy_id, event.action, mode, event.clone());
        if event.action == Action::Kill {
            entry.success = event.signal_outcome == Some(SignalOutcome::Accepted);
            if !entry.success {
                entry.failure_reason = match (event.signal_outcome, event.signal_error) {
                    // The trace object reports its own refusals as -1, which is also what EPERM is.
                    (Some(SignalOutcome::Failed), -1) => {
                        "kernel refused signal (-1): protected process or not permitted".to_owned()
                    }
                    (Some(SignalOutcome::Failed), error) => {
                        format!("kernel signal helper failed: {error}")
                    }
                    _ => "signal outcome unknown (legacy trace object)".to_owned(),
                };
            }
        }
        lock(&self.inner.log).push(entry, None, false);
    }

    /// Rows to send, oldest first. A row waits a moment for the result of its kill.
    pub fn drain_log(&self, limit: usize, out: &mut Vec<EnforcementEntry>) {
        lock(&self.inner.log).drain(limit, Instant::now(), out);
    }

    pub fn log_pending(&self) -> bool {
        lock(&self.inner.log).pending(Instant::now())
    }

    /// Sends the waiting rows without a result; for the last batch before a stop.
    pub fn release_outcome_hold(&self) {
        lock(&self.inner.log).release_hold();
    }

    /// The newest rows, sent or not.
    pub fn recent_log(&self, limit: usize) -> Vec<EnforcementEntry> {
        lock(&self.inner.log).recent(limit)
    }

    pub fn clear_log(&self) {
        lock(&self.inner.log).clear();
    }

    pub fn status(&self) -> EnforceStatus {
        let policies = self.read().matcher.rules().len();
        let deferred = lock(&self.inner.deferred).available();
        let pidfd = self.inner.signals.supported();
        let (lsm_policies, denials) =
            self.inner
                .lsm
                .as_ref()
                .map_or_else(Default::default, |lsm| {
                    let lsm = lock(lsm);
                    (lsm.active().to_vec(), lsm.denials())
                });
        EnforceStatus {
            policies,
            log_dropped: lock(&self.inner.log).dropped(),
            termination_mode: match (pidfd, deferred) {
                (true, true) => "pidfd_verified_start_time+deferred_exact_identity_next_hook_1s",
                (true, false) => "pidfd_verified_start_time",
                (false, true) => "deferred_exact_identity_next_hook_1s",
                (false, false) => "unsupported",
            },
            can_kill: pidfd || deferred,
            kernel_enforces: self.inner.kernel_enforces,
            lsm: self.inner.settings.lsm,
            lsm_policies,
            // Both come with the setting of the control plane.
            lsm_candidates: Vec::new(),
            lsm_host_off: false,
            lsm_unsure: denials.unsure,
            lsm_denied: denials.policy,
            lsm_denied_killed: denials.killed,
            lsm_denied_armed: denials.armed,
            chain_kills: self.inner.chain_kills.load(Ordering::Relaxed),
            chain_arms: self.inner.chain_arms.load(Ordering::Relaxed),
        }
    }
}

const _: () = {
    const fn shared<T: Send + Sync>() {}
    shared::<Enforcer>();
};

//! An enforcer on in-memory maps with a fake of the signal calls.

#![allow(dead_code, reason = "each test binary uses a part")]

use std::sync::{Arc, Mutex, PoisonError};
use std::time::SystemTime;

use rustix::time::{ClockId, clock_gettime};
use wafio_host_bpf::PerCpu;
use wafio_host_bpf::abi::{
    DeferredSignal, LsmArm, LsmCtl, LsmNameKey, LsmPathKey, LsmSlot, TraceEnforceRule,
    TracePriorityCtl, TracePriorityRule,
};
use wafio_host_bpf::fake::{FakeMap, lsm_maps, trace_maps};
use wafio_host_enforce::{
    EnforceSettings, Enforcer, KillOutcome, LsmState, ReplaceReport, Signals,
};
use wafio_host_model::Timestamp;
use wafio_host_model::trace::{EVENT_KINDS, EnforcementPolicy, Observed, TraceEvent};
use wafio_host_protect::{Background, ProcessRef, ProtectSettings, ProtectedSet};

/// Above any process id of Linux, so nothing is read for it from /proc.
pub const PID: u32 = 999_000_001;
pub const START_NS: u64 = 5_000_000_000;

pub struct FakeSignals {
    pub outcome: Mutex<KillOutcome>,
    pub supported: bool,
    pub killed: Mutex<Vec<(u32, u64)>>,
    on_signal: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl FakeSignals {
    pub fn killed(&self) -> Vec<(u32, u64)> {
        self.killed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Runs `check` during the next signal, while the row of that kill has no result.
    pub fn during_the_next_signal(&self, check: impl FnOnce() + Send + 'static) {
        *self
            .on_signal
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(Box::new(check));
    }

    pub fn answer(&self, outcome: KillOutcome) {
        *self.outcome.lock().unwrap_or_else(PoisonError::into_inner) = outcome;
    }
}

impl Signals for FakeSignals {
    fn kill(&self, process: ProcessRef<'_>) -> KillOutcome {
        self.killed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((process.pid, process.start_ns));
        let check = self
            .on_signal
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(check) = check {
            check();
        }
        self.outcome
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn supported(&self) -> bool {
        self.supported
    }
}

pub struct Setup {
    pub rules_capacity: u32,
    pub lsm: bool,
    /// Hooks of the LSM object that have no program.
    pub missing_hooks: &'static [&'static str],
    pub task_arms: u32,
    pub supported: bool,
    pub outcome: KillOutcome,
    pub deferred: bool,
    pub priority_ring: bool,
    pub protect: ProtectSettings,
}

impl Default for Setup {
    fn default() -> Self {
        Self {
            rules_capacity: 64,
            lsm: false,
            missing_hooks: &[],
            task_arms: 4096,
            supported: true,
            outcome: KillOutcome::Accepted,
            deferred: true,
            priority_ring: true,
            protect: ProtectSettings::default(),
        }
    }
}

pub struct LsmFakes {
    pub ctl: FakeMap<u32, LsmCtl>,
    pub slots: FakeMap<u32, LsmSlot>,
    pub names: FakeMap<LsmNameKey, u64>,
    pub paths: FakeMap<LsmPathKey, u64>,
    pub stats: FakeMap<u32, PerCpu<u64>>,
    pub arm_task: FakeMap<u32, LsmArm>,
    pub arm_cgroup: FakeMap<u64, LsmArm>,
    pub arm_until: FakeMap<u32, u64>,
}

impl LsmFakes {
    pub fn control(&self) -> LsmCtl {
        self.ctl.entries()[0].1
    }
}

pub struct Host {
    pub enforcer: Enforcer,
    pub signals: Arc<FakeSignals>,
    pub rules: FakeMap<u32, TraceEnforceRule>,
    pub deferred: FakeMap<u32, DeferredSignal>,
    pub priority_rules: FakeMap<u32, TracePriorityRule>,
    pub priority_ctl: FakeMap<u32, TracePriorityCtl>,
    pub priority_names: FakeMap<u64, u8>,
    pub keep_names: FakeMap<u64, u8>,
    pub lsm: LsmFakes,
    _background: Background,
}

impl Setup {
    pub async fn start(self) -> Host {
        let rules = FakeMap::new(self.rules_capacity);
        let deferred = FakeMap::new(4096);
        let priority_rules = FakeMap::array(32);
        let priority_ctl = FakeMap::array(1);
        let priority_names = FakeMap::new(256);
        let keep_names = FakeMap::new(1024);
        let lsm = LsmFakes {
            ctl: FakeMap::array(1),
            slots: FakeMap::array(64),
            names: FakeMap::new(1024),
            paths: FakeMap::new(1024),
            stats: FakeMap::array(3),
            arm_task: FakeMap::new(self.task_arms),
            arm_cgroup: FakeMap::new(1024),
            arm_until: FakeMap::array(1),
        };

        let trace = trace_maps();
        let mut maps = trace.enforce;
        maps.rules = rules.boxed();
        maps.deferred = self.deferred.then(|| deferred.boxed());
        maps.priority_rules = Some(priority_rules.boxed());
        maps.priority_ctl = Some(priority_ctl.boxed());
        maps.priority_names = Some(priority_names.boxed());
        maps.keep_names = Some(keep_names.boxed());
        let object = self.lsm.then(|| {
            let mut maps = lsm_maps();
            maps.ctl = lsm.ctl.boxed();
            maps.slots = lsm.slots.boxed();
            maps.names = lsm.names.boxed();
            maps.paths = lsm.paths.boxed();
            maps.stats = lsm.stats.boxed();
            maps.arm_task = lsm.arm_task.boxed();
            maps.arm_cgroup = lsm.arm_cgroup.boxed();
            maps.arm_until = lsm.arm_until.boxed();
            maps.hooks
                .retain(|hook| !self.missing_hooks.contains(&hook.as_str()));
            maps
        });

        let agent_pid = std::process::id();
        let (protect, background) = ProtectedSet::start(self.protect, trace.protect, agent_pid)
            .expect("the protected set starts");
        let signals = Arc::new(FakeSignals {
            outcome: Mutex::new(self.outcome),
            supported: self.supported,
            killed: Mutex::default(),
            on_signal: Mutex::default(),
        });
        let settings = EnforceSettings {
            agent_pid,
            lsm: if self.lsm {
                LsmState::Active
            } else {
                LsmState::Off
            },
            priority_ring: self.priority_ring,
        };
        Host {
            enforcer: Enforcer::new(maps, object, protect, signals.clone(), settings),
            signals,
            rules,
            deferred,
            priority_rules,
            priority_ctl,
            priority_names,
            keep_names,
            lsm,
            _background: background,
        }
    }
}

pub async fn host() -> Host {
    Setup::default().start().await
}

impl Host {
    /// An event as a record without marks gives it.
    pub fn on_event(&self, event: &mut TraceEvent) {
        let mut observed = Observed::from(std::mem::take(event));
        self.enforcer.on_event(&mut observed);
        *event = observed.event;
    }

    #[track_caller]
    pub fn replace(&self, policies: Vec<EnforcementPolicy>) -> ReplaceReport {
        self.enforcer
            .replace_policies(policies)
            .expect("the policies are accepted")
    }
}

/// An enabled policy that matches every event, with a kill already confirmed.
pub fn policy(id: u32, action: &str) -> EnforcementPolicy {
    EnforcementPolicy {
        id,
        name: format!("policy {id}"),
        enabled: true,
        action: action.into(),
        kill_acknowledged: true,
        ..EnforcementPolicy::default()
    }
}

pub fn now_ns() -> u64 {
    let now = clock_gettime(ClockId::Monotonic);
    u64::try_from(now.tv_sec).unwrap() * 1_000_000_000 + u64::try_from(now.tv_nsec).unwrap()
}

pub fn event(name: &str) -> TraceEvent {
    let kind = EVENT_KINDS
        .iter()
        .find(|kind| kind.name == name)
        .expect("an event kind");
    TraceEvent {
        kind: kind.id,
        name: kind.name,
        category: kind.category,
        pid: PID,
        comm: "bash".into(),
        process_start_ns: START_NS,
        monotonic_ns: now_ns(),
        timestamp: Timestamp::from(SystemTime::now()),
        ..TraceEvent::default()
    }
}

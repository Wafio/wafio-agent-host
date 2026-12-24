//! The probes that are attached only while a policy or Kill blocking needs their events. The kernel can take seconds
//! to attach one or to take it off, so a thread of its own does both and a new wish waits for it a moment at most.

#[cfg(test)]
mod tests;

use std::{
    collections::BTreeMap,
    sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError},
    thread,
    time::Duration,
};

use aya::Ebpf;

use super::{
    DroppedProgram,
    attach::{self, Failure, Link},
};
use crate::{
    BoxMap, DemandProbes, ProbeNeeds,
    abi::{OPEN_FILE, TraceOpenCtl},
    probes::{Demand, Hook, TRACE_PROBES, TraceProbe},
};

/// How long a new wish, or the stop, waits for the kernel.
const PATIENCE: Duration = Duration::from_secs(1);
const STILL_ATTACHING: &str = "the kernel is still attaching it";
/// The probe whose events the kernel holds back for while its switch is on.
const OPEN_PROBE: &str = "security_file_open";

/// The probes on demand in a status. One that nothing wants is in neither list.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DemandReport {
    pub attached: Vec<String>,
    /// Probe name and the reason a wanted one is not attached.
    pub missing: BTreeMap<String, String>,
}

/// What the thread asks of the kernel.
trait Kernel: Send {
    fn attach(&mut self, probe: &TraceProbe) -> Result<Link, Failure>;
    /// Called before the link of the probe is dropped.
    fn release(&mut self, probe: &TraceProbe);
    /// Whether the probe, once attached, has to stay until the stop.
    fn stays(&self, probe: &TraceProbe) -> bool;
}

#[derive(Default)]
struct Slot {
    wanted: bool,
    /// The kernel was asked to attach for this wish.
    tried: bool,
    attached: bool,
    error: Option<String>,
}

struct State {
    /// By [`Shared::probes`].
    slots: Vec<Slot>,
    /// The slot the thread is in the kernel for.
    busy: Option<usize>,
    stopped: bool,
}

struct Shared {
    probes: Vec<&'static TraceProbe>,
    stays: Vec<bool>,
    state: Mutex<State>,
    changed: Condvar,
}

impl Shared {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The next slot with something to do: `true` to attach it, `false` to take it off.
    fn next(&self, state: &State) -> Option<(usize, bool)> {
        state.slots.iter().enumerate().find_map(|(at, slot)| {
            let wanted = slot.wanted && !state.stopped;
            if slot.attached && !wanted && (state.stopped || !self.stays[at]) {
                Some((at, false))
            } else if !slot.attached && wanted && !slot.tried {
                Some((at, true))
            } else {
                None
            }
        })
    }

    /// Waits until every probe is as the wish has it, but no longer than [`PATIENCE`].
    fn settle<'a>(&self, state: MutexGuard<'a, State>) -> MutexGuard<'a, State> {
        self.changed.notify_all();
        self.changed
            .wait_timeout_while(state, PATIENCE, |state| {
                state.busy.is_some() || self.next(state).is_some()
            })
            .unwrap_or_else(PoisonError::into_inner)
            .0
    }

    fn report(&self, state: &State) -> DemandReport {
        let mut report = DemandReport::default();
        for (at, (probe, slot)) in self.probes.iter().zip(&state.slots).enumerate() {
            let wanted = slot.wanted && !state.stopped;
            let busy = state.busy == Some(at);
            let label = probe.label().to_owned();
            // A probe on its way off that is wanted again comes back.
            if slot.attached && !(busy && wanted) {
                report.attached.push(label);
            } else if wanted && (busy || !slot.tried) {
                report.missing.insert(label, STILL_ATTACHING.to_owned());
            } else if wanted && let Some(error) = &slot.error {
                report.missing.insert(label, error.clone());
            }
        }
        report
    }
}

/// Attaches and takes off until the stop. The links live here.
fn work(shared: &Shared, mut kernel: impl Kernel) {
    let mut links: Vec<Option<Link>> = shared.probes.iter().map(|_| None).collect();
    let mut state = shared.state();
    loop {
        let Some((at, attach)) = shared.next(&state) else {
            shared.changed.notify_all();
            if state.stopped {
                return;
            }
            state = shared
                .changed
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
            continue;
        };
        state.busy = Some(at);
        state.slots[at].tried |= attach;
        drop(state);
        let probe = shared.probes[at];
        let answer = if attach {
            Some(kernel.attach(probe))
        } else {
            kernel.release(probe);
            links[at] = None;
            None
        };
        state = shared.state();
        state.busy = None;
        let slot = &mut state.slots[at];
        match answer {
            Some(Ok(link)) => {
                links[at] = Some(link);
                slot.attached = true;
            }
            // A kernel built without the function has nothing to report.
            Some(Err(failure)) if probe.may_be_absent && failure.absent => {}
            Some(Err(failure)) => slot.error = Some(failure.reason),
            None => slot.attached = false,
        }
    }
}

/// The handle on the probes on demand of a [`TraceProgram`](super::TraceProgram).
#[derive(Clone)]
pub struct TraceDemand {
    shared: Arc<Shared>,
}

impl TraceDemand {
    /// The probes of the loaded object; `open_ctl` is its switch for the file of an open.
    pub(super) fn start(
        object: Arc<Mutex<Ebpf>>,
        dropped: Vec<DroppedProgram>,
        open_ctl: Option<BoxMap<u32, TraceOpenCtl>>,
    ) -> Self {
        Self::with_kernel(Loaded {
            object,
            dropped,
            open_ctl,
            exits_stay: exits_stay(&rustix::system::uname().release().to_string_lossy()),
        })
    }

    fn with_kernel(kernel: impl Kernel + 'static) -> Self {
        let probes: Vec<&TraceProbe> = TRACE_PROBES
            .iter()
            .filter(|probe| probe.on_demand.is_some())
            .collect();
        let shared = Arc::new(Shared {
            stays: probes.iter().map(|probe| kernel.stays(probe)).collect(),
            state: Mutex::new(State {
                slots: probes.iter().map(|_| Slot::default()).collect(),
                busy: None,
                stopped: false,
            }),
            probes,
            changed: Condvar::new(),
        });
        let worker = Arc::clone(&shared);
        thread::spawn(move || work(&worker, kernel));
        Self { shared }
    }

    pub fn report(&self) -> DemandReport {
        self.shared.report(&self.shared.state())
    }

    /// Takes every probe off, also one that the kernel attaches later, and ignores every later wish.
    pub(super) fn stop(&self) {
        let mut state = self.shared.state();
        state.stopped = true;
        drop(self.shared.settle(state));
    }
}

impl DemandProbes for TraceDemand {
    fn follow(&self, needs: ProbeNeeds) {
        let mut state = self.shared.state();
        if state.stopped {
            return;
        }
        for (probe, slot) in self.shared.probes.iter().zip(&mut state.slots) {
            slot.wanted = probe.on_demand.is_some_and(|demand| wanted(needs, demand));
            (slot.tried, slot.error) = (false, None);
        }
        let report = self.shared.report(&self.shared.settle(state));
        for (probe, reason) in report.missing {
            tracing::warn!("probe on {probe} not attached: {reason}");
        }
    }
}

fn wanted(needs: ProbeNeeds, demand: Demand) -> bool {
    match demand {
        Demand::Accepts => needs.accepts,
        Demand::OpenFiles => needs.open_files,
        Demand::Unlinks => needs.unlinks,
        Demand::Renames => needs.renames,
        Demand::RefusedSends => needs.refused_sends,
    }
}

/// Before Linux 5.13 a tracing program that was taken off cannot be attached again.
fn exits_stay(release: &str) -> bool {
    let mut numbers = release
        .split(|c: char| !c.is_ascii_digit())
        .map_while(|number| number.parse::<u32>().ok());
    let version = (numbers.next(), numbers.next());
    matches!(version, (Some(major), Some(minor)) if (major, minor) < (5, 13))
}

struct Loaded {
    object: Arc<Mutex<Ebpf>>,
    dropped: Vec<DroppedProgram>,
    open_ctl: Option<BoxMap<u32, TraceOpenCtl>>,
    exits_stay: bool,
}

impl Loaded {
    /// Says whether opens wait for the file the probe sees. Without open results none waits for anything.
    fn turn(&mut self, on: bool) -> Result<(), String> {
        let Some(switch) = &mut self.open_ctl else {
            return Ok(());
        };
        let mut ctl = switch
            .get(&0)
            .map_err(|error| error.to_string())?
            .unwrap_or_default();
        if ctl.defer == 0 {
            return Err("open results are off".to_owned());
        }
        ctl.defer = ctl.defer & !OPEN_FILE | if on { OPEN_FILE } else { 0 };
        switch.insert(&0, &ctl).map_err(|error| error.to_string())
    }
}

impl Kernel for Loaded {
    fn attach(&mut self, probe: &TraceProbe) -> Result<Link, Failure> {
        let mut object = self.object.lock().unwrap_or_else(PoisonError::into_inner);
        let link = attach::on_demand(&mut object, probe, &self.dropped)?;
        drop(object);
        if probe.name == OPEN_PROBE {
            // The link drops with the error.
            self.turn(true).map_err(Failure::present)?;
        }
        Ok(link)
    }

    fn release(&mut self, probe: &TraceProbe) {
        // Else a kill candidate waits for the end of its open.
        if probe.name == OPEN_PROBE
            && let Err(error) = self.turn(false)
        {
            tracing::debug!("switch of {OPEN_PROBE}: {error}");
        }
    }

    fn stays(&self, probe: &TraceProbe) -> bool {
        probe.hook == Hook::Fexit && self.exits_stay
    }
}

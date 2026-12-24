//! Runtime tracing: load, attach, start and stop. The order protects the processes no kill may hit before the first
//! program can report one.

use std::{
    fmt::Display,
    fs,
    path::{Path, PathBuf},
    process,
    sync::Arc,
};

use anyhow::anyhow;
use serde_json::json;
use tokio_util::sync::DropGuard;
use wafio_host_bpf::{KprobeTwins, LsmMaps, MapSizes, TraceMaps, TraceProgram};
use wafio_host_enforce::{EnforceSettings, Enforcer, LsmState, PidfdSignals};
use wafio_host_enrich::Containers;
use wafio_host_protect::{self as protect, ProtectSettings, ProtectedSet};
use wafio_host_trace::{Readers, TraceRuntime, TraceSettings};

use super::part::{Started, Work};
use crate::{
    adapters::Tracing,
    lsm_boot::{LsmPlan, kernel_lsm_plan},
};

const LSM_OBJECT: &str = "wafio_lsm.o";

pub(super) struct TracingPlan {
    pub object: PathBuf,
    /// Kill policies also deny the operation, where the kernel runs BPF-LSM.
    pub deny: bool,
    pub protect: ProtectSettings,
    pub sizes: MapSizes,
    pub pin_dir: PathBuf,
    pub containers: Containers,
    /// Ends the refresh of `containers`: tracing alone reads them.
    pub following: DropGuard,
}

struct TracingWork {
    runtime: TraceRuntime,
    readers: Readers,
    /// Its LSM programs detach when it drops.
    program: TraceProgram,
    /// Ends the refresh of the protected set when it drops.
    _protect: protect::Background,
    _following: DropGuard,
}

impl Work for TracingWork {
    fn failed(&self) -> bool {
        self.readers.failed()
    }

    fn stop(self: Box<Self>) -> anyhow::Result<()> {
        let stopped = self.runtime.stop(self.readers);
        let detached = self.program.detach();
        both(stopped.map_err(Into::into), detached.map_err(Into::into))
    }
}

/// Neither failure may hide the other.
fn both(stopped: anyhow::Result<()>, detached: anyhow::Result<()>) -> anyhow::Result<()> {
    match (stopped, detached) {
        (Err(stopped), Err(detached)) => Err(anyhow!("{detached}; {stopped}")),
        (stopped, detached) => detached.and(stopped),
    }
}

pub(super) fn start(plan: TracingPlan) -> anyhow::Result<Started<Tracing>> {
    let agent_pid = process::id();
    let (mut program, load) =
        TraceProgram::load(&plan.object, &plan.sizes, KprobeTwins::Auto, &plan.pin_dir)?;
    let TraceMaps {
        protect,
        enforce,
        mut runtime,
    } = program.take_maps()?;
    let rings = program.take_rings()?;
    // The start of the runtime writes it again and reports a failure.
    let _ = TraceRuntime::prepare(&mut runtime, agent_pid);
    let (protect, refresh) = ProtectedSet::start(plan.protect, protect, agent_pid)?;
    let (links, attach) = program.attach()?;
    let (lsm_maps, lsm) = arrange_lsm(plan.deny, &plan.object, kernel_lsm_plan(), |object| {
        program.load_lsm(object)
    });
    let enforcer = Enforcer::new(
        enforce,
        lsm_maps,
        protect.clone(),
        Arc::new(PidfdSignals::detect()),
        EnforceSettings {
            agent_pid,
            lsm,
            priority_ring: rings.1.is_some(),
        },
    );
    let probes = attach.attached.len();
    let settings = TraceSettings {
        agent_pid,
        load,
        attach,
        demand: Some(program.demand_probes()),
        sizes: plan.sizes,
    };
    let (runtime, readers) = TraceRuntime::start(
        links,
        runtime,
        rings,
        enforcer.clone(),
        protect,
        plan.containers,
        settings,
    )?;
    tracing::info!("eBPF runtime security tracing active ({probes} probes)");
    let part = Tracing {
        runtime: runtime.clone(),
        enforcer,
    };
    let work = TracingWork {
        runtime,
        readers,
        program,
        _protect: refresh,
        _following: plan.following,
    };
    Ok(Started {
        part,
        work: Box::new(work),
    })
}

/// Loads the LSM object where the settings and the kernel want it. Whatever fails, a Kill policy still kills.
fn arrange_lsm<E: Display>(
    deny: bool,
    trace_object: &Path,
    plan: LsmPlan,
    load: impl FnOnce(&Path) -> Result<LsmMaps, E>,
) -> (Option<LsmMaps>, LsmState) {
    if !deny {
        let state = if plan.attach {
            LsmState::Off
        } else {
            plan.state
        };
        return (None, state);
    }
    if let Some(note) = &plan.note {
        tracing::warn!("[trace] {note}");
    }
    if !plan.attach {
        return (None, plan.state);
    }
    let object = trace_object.with_file_name(LSM_OBJECT);
    if let Err(error) = fs::metadata(&object) {
        let object = object.display();
        tracing::warn!(
            "[trace] BPF-LSM object {object} not found ({error}): Kill policies kill but do not deny the operation"
        );
        return (None, LsmState::MissingObject);
    }
    match load(&object) {
        Ok(maps) => {
            let state = json!(plan.state);
            tracing::info!(
                "[trace] BPF-LSM attached ({}, state {}): Kill policies deny the operation before the kill",
                maps.hooks.join(", "),
                state.as_str().unwrap_or_default()
            );
            (Some(maps), plan.state)
        }
        Err(error) => {
            tracing::warn!(
                "[trace] BPF-LSM not attached: {error}: Kill policies kill but do not deny the operation"
            );
            (None, LsmState::Failed)
        }
    }
}

#[cfg(test)]
mod tests;

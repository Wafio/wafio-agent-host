//! Attaches the probes of the trace object and the programs of the LSM object, and says which do not run.

#[cfg(test)]
mod tests;

use std::{collections::BTreeMap, io};

use aya::{
    Ebpf,
    programs::{
        KProbe, Lsm, Program, ProgramError, RawTracePoint, TracePoint, trace_point::TracePointError,
    },
};

use super::{DroppedProgram, TraceAttachReport, TraceLinks};
use crate::{
    loader::chain,
    probes::{self, Hook, KprobeSymbols, LSM_PROGRAMS, TRACE_PROBES, TraceProbe},
};

const NOT_IN_OBJECT: &str = "program missing from BPF object";

/// Attaches every probe that the kernel and the object allow: a chosen kprobe twin, or else the tracepoint.
pub(super) fn probes(
    object: &mut Ebpf,
    twins: &KprobeSymbols,
    dropped: &[DroppedProgram],
) -> (TraceLinks, TraceAttachReport) {
    let mut run = Run::default();
    for probe in &TRACE_PROBES {
        if let Some(symbol) = twins.get(probe.name)
            && let Some(link) = attach_twin(object, probe, symbol, dropped)
        {
            run.kprobes.push(probe.name.to_owned());
            run.attached(probe, link);
            continue;
        }
        let name = probe.program();
        let refused = why_dropped(dropped, &name);
        match object.program_mut(&name).filter(|_| refused.is_none()) {
            Some(program) => match attach_tracepoint(program, probe) {
                Ok(link) => run.attached(probe, link),
                Err(error) => run.failed(probe, &error),
            },
            None => run.missing_program(probe, refused),
        }
    }
    run.finish()
}

/// Attaches every LSM program that loaded and returns the hooks that run. A refused one joins `dropped`. The links
/// stay in the object.
pub(super) fn lsm(object: &mut Ebpf, dropped: &mut Vec<DroppedProgram>) -> Vec<String> {
    let mut hooks = Vec::new();
    for (name, hook) in LSM_PROGRAMS {
        if why_dropped(dropped, name).is_some() {
            continue;
        }
        let Some(program) = object.program_mut(name) else {
            continue;
        };
        match attach_lsm(program) {
            Ok(()) => hooks.push(hook.to_owned()),
            Err(error) => {
                let reason = chain(&error);
                tracing::warn!("BPF-LSM program {name} not attached: {reason}");
                dropped.push(DroppedProgram {
                    name: name.to_owned(),
                    reason,
                });
            }
        }
    }
    hooks
}

fn why_dropped<'a>(dropped: &'a [DroppedProgram], program: &str) -> Option<&'a str> {
    let dropped = dropped.iter().find(|dropped| dropped.name == program);
    dropped.map(|dropped| dropped.reason.as_str())
}

fn rejected(why: &str) -> String {
    format!("rejected at load, object loaded without it: {why}")
}

/// What became of the probes.
#[derive(Default)]
struct Run {
    links: Vec<Box<dyn Send>>,
    attached: Vec<String>,
    kprobes: Vec<String>,
    missing: BTreeMap<String, String>,
    /// Probes this kernel or object is not expected to have.
    absent: usize,
}

impl Run {
    fn attached(&mut self, probe: &TraceProbe, link: Box<dyn Send>) {
        self.links.push(link);
        self.attached.push(probe.name.to_owned());
    }

    /// An object of an older release lacks the maintenance programs, which emit no event: that is no gap.
    fn missing_program(&mut self, probe: &TraceProbe, refused: Option<&str>) {
        let program = probe.program();
        if probe.maintenance && refused.is_none() {
            self.absent += 1;
            tracing::info!("trace program {program:?} is not in the BPF object, skipping");
            return;
        }
        let reason = refused.map_or_else(|| NOT_IN_OBJECT.to_owned(), rejected);
        tracing::warn!("trace program {program:?} not available ({reason}), skipping");
        self.missing.insert(probe.name.to_owned(), reason);
    }

    /// Some syscalls do not exist on every architecture and kernel, so neither do their tracepoints.
    fn failed(&mut self, probe: &TraceProbe, error: &ProgramError) {
        let (group, name) = (probe.hook.group(), probe.name);
        if probe.may_be_absent && is_not_found(error) {
            self.absent += 1;
            tracing::info!("tracepoint {group}/{name} absent on this kernel, skipping");
            return;
        }
        let reason = chain(error);
        tracing::warn!("attach {group}/{name} failed: {reason}, skipping");
        self.missing.insert(name.to_owned(), reason);
    }

    fn finish(self) -> (TraceLinks, TraceAttachReport) {
        let expected = TRACE_PROBES.len() - self.absent;
        tracing::info!("attached {}/{expected} tracepoints", self.attached.len());
        if !self.kprobes.is_empty() {
            tracing::info!(
                "{} user-string syscall hooks attached as kprobes (this kernel's syscall tracepoints copy user \
                 memory): [{}]",
                self.kprobes.len(),
                self.kprobes.join(" ")
            );
        }
        let report = TraceAttachReport {
            expected,
            open_results: probes::open_results_ready(&self.attached),
            protection_inherited: probes::protection_inherited(&self.attached),
            attached: self.attached,
            missing: self.missing,
            kprobes: self.kprobes,
        };
        (TraceLinks { _links: self.links }, report)
    }
}

fn is_not_found(error: &ProgramError) -> bool {
    matches!(
        error,
        ProgramError::TracePointError(TracePointError::FileError { io_error, .. })
            if io_error.kind() == io::ErrorKind::NotFound
    )
}

/// `None` leaves the probe to its tracepoint.
fn attach_twin(
    object: &mut Ebpf,
    probe: &TraceProbe,
    symbol: &str,
    dropped: &[DroppedProgram],
) -> Option<Box<dyn Send>> {
    let (twin, name) = (probe.twin_program(), probe.name);
    let refused = why_dropped(dropped, &twin);
    let Some(program) = object.program_mut(&twin).filter(|_| refused.is_none()) else {
        let reason = refused.map_or_else(|| NOT_IN_OBJECT.to_owned(), rejected);
        tracing::warn!("kprobe twin {twin} not available ({reason}); attaching tracepoint {name}");
        return None;
    };
    attach_kprobe(program, symbol)
        .inspect_err(|error| {
            let reason = chain(error);
            tracing::warn!(
                "kprobe {symbol} for {twin} failed: {reason}; attaching tracepoint {name}"
            );
        })
        .ok()
}

fn attach_kprobe(program: &mut Program, symbol: &str) -> Result<Box<dyn Send>, ProgramError> {
    let program: &mut KProbe = program.try_into()?;
    let id = program.attach(symbol, 0)?;
    Ok(Box::new(program.take_link(id)?))
}

fn attach_tracepoint(
    program: &mut Program,
    probe: &TraceProbe,
) -> Result<Box<dyn Send>, ProgramError> {
    match probe.hook {
        Hook::RawSched => {
            let program: &mut RawTracePoint = program.try_into()?;
            let id = program.attach(probe.name)?;
            Ok(Box::new(program.take_link(id)?))
        }
        Hook::Sched | Hook::Syscall => {
            let program: &mut TracePoint = program.try_into()?;
            let id = program.attach(probe.hook.group(), probe.name)?;
            Ok(Box::new(program.take_link(id)?))
        }
    }
}

fn attach_lsm(program: &mut Program) -> Result<(), ProgramError> {
    let program: &mut Lsm = program.try_into()?;
    program.attach()?;
    Ok(())
}

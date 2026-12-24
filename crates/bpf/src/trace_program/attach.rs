//! Attaches the probes of the trace object and the programs of the LSM object, and says which do not run.

#[cfg(test)]
mod tests;

use std::{collections::BTreeMap, io};

use aya::{
    Ebpf,
    programs::{
        FEntry, FExit, KProbe, Lsm, Program, ProgramError, RawTracePoint, TracePoint,
        trace_point::TracePointError,
    },
};

use super::{DroppedProgram, TraceAttachReport, TraceLinks};
use crate::{
    loader::chain,
    probes::{
        self, Hook, IA32_PROGRAM, KprobeSymbols, LSM_PROGRAMS, TRACE_PROBES, TraceProbe,
        ia32_functions, kernel_functions,
    },
};

const NOT_IN_OBJECT: &str = "program missing from BPF object";

/// Why a probe is not attached, and whether that is because the kernel has no such tracepoint or function.
pub(crate) struct Failure {
    pub(crate) reason: String,
    pub(crate) absent: bool,
}

impl Failure {
    fn of(error: &ProgramError) -> Self {
        Self {
            reason: chain(error),
            absent: is_not_found(error),
        }
    }

    pub(super) fn present(reason: String) -> Self {
        Self {
            reason,
            absent: false,
        }
    }
}

pub(crate) type Link = Box<dyn Send>;

/// Attaches every probe that the kernel and the object allow: a chosen kprobe twin, or else the tracepoint. Probes on
/// demand wait for a policy and are not expected.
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
        if probe.on_demand.is_some() {
            run.absent += 1;
            continue;
        }
        let name = probe.program();
        let refused = why_dropped(dropped, &name);
        if refused.is_some() || object.program(&name).is_none() {
            run.missing_program(probe, refused);
            continue;
        }
        match attach_probe(object, probe) {
            Ok(link) => run.attached(probe, link),
            Err(failure) => run.failed(probe, &failure),
        }
    }
    run.finish()
}

/// Attaches one probe on demand, or says why the object has no program for it.
pub(super) fn on_demand(
    object: &mut Ebpf,
    probe: &TraceProbe,
    dropped: &[DroppedProgram],
) -> Result<Link, Failure> {
    match why_dropped(dropped, &probe.program()) {
        Some(why) => Err(Failure::present(rejected(why))),
        None => attach_probe(object, probe),
    }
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
    links: Vec<Link>,
    attached: Vec<String>,
    kprobes: Vec<String>,
    missing: BTreeMap<String, String>,
    /// Probes this kernel or object is not expected to have.
    absent: usize,
}

impl Run {
    fn attached(&mut self, probe: &TraceProbe, link: Link) {
        self.links.push(link);
        self.attached.push(probe.label().to_owned());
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
        self.missing.insert(probe.label().to_owned(), reason);
    }

    /// Some syscalls and functions do not exist on every architecture and kernel.
    fn failed(&mut self, probe: &TraceProbe, failure: &Failure) {
        let (group, name) = (probe.hook.group(), probe.name);
        if probe.may_be_absent && failure.absent {
            self.absent += 1;
            tracing::info!("{group}/{name} absent on this kernel, skipping");
            return;
        }
        let reason = &failure.reason;
        tracing::warn!("attach {group}/{name} failed: {reason}, skipping");
        self.missing
            .insert(probe.label().to_owned(), reason.clone());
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
) -> Option<Link> {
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

fn attach_kprobe(program: &mut Program, symbol: &str) -> Result<Link, ProgramError> {
    let program: &mut KProbe = program.try_into()?;
    let id = program.attach(symbol, 0)?;
    Ok(Box::new(program.take_link(id)?))
}

/// Attaches one probe of the table with its program, which the object has.
pub(crate) fn attach_probe(object: &mut Ebpf, probe: &TraceProbe) -> Result<Link, Failure> {
    if probe.hook == Hook::Kprobe {
        return attach_function(object, probe);
    }
    let program = program_of(object, &probe.program())?;
    attach_to(program, probe).map_err(|error| Failure::of(&error))
}

fn program_of<'a>(object: &'a mut Ebpf, name: &str) -> Result<&'a mut Program, Failure> {
    let missing = || Failure::present(NOT_IN_OBJECT.to_owned());
    object.program_mut(name).ok_or_else(missing)
}

fn attach_to(program: &mut Program, probe: &TraceProbe) -> Result<Link, ProgramError> {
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
        Hook::Kprobe => attach_kprobe(program, probe.name),
        Hook::Fexit => {
            let program: &mut FExit = program.try_into()?;
            let id = program.attach()?;
            Ok(Box::new(program.take_link(id)?))
        }
    }
}

/// A kprobe on the function of the probe or, where the kernel has that function and refuses the probe, the first
/// program of `instead` that attaches: it allows none there, or a module has a function of the same name.
fn attach_function(object: &mut Ebpf, probe: &TraceProbe) -> Result<Link, Failure> {
    let program = program_of(object, &probe.program())?;
    let refused = match attach_kprobe(program, probe.name) {
        Ok(link) => return Ok(link),
        Err(error) => chain(&error),
    };
    // The kernel answers a refused probe as it answers a missing function, so the symbol table decides.
    let mut names = ia32_functions();
    names.push(probe.name.to_owned());
    let found = kernel_functions(&names)
        .map_err(|error| Failure::present(format!("probe {}: {refused} ({error})", probe.name)))?;
    if !found.contains(probe.name) {
        return Err(Failure {
            reason: refused,
            absent: true,
        });
    }
    let mut reason = refused;
    for &instead in probe.instead {
        let attached = match object.program_mut(instead) {
            Some(program) if instead == IA32_PROGRAM => {
                let ia32 = names.iter().filter(|name| found.contains(*name));
                attach_each(program, ia32.filter(|name| *name != probe.name))
            }
            Some(program) => attach_fentry(program),
            None => continue,
        };
        match attached {
            Ok(link) => return Ok(link),
            Err(error) => reason = format!("{reason}; {instead}: {error}"),
        }
    }
    let name = probe.name;
    Err(Failure::present(format!(
        "the kernel has {name} and refuses a probe on it: {reason}"
    )))
}

/// One kprobe on each function, or none of them.
fn attach_each<'a>(
    program: &mut Program,
    functions: impl Iterator<Item = &'a String>,
) -> Result<Link, String> {
    let links: Vec<Link> = functions
        .map(|function| {
            attach_kprobe(program, function)
                .map_err(|error| format!("{function}: {}", chain(&error)))
        })
        .collect::<Result<_, _>>()?;
    if links.is_empty() {
        return Err("the kernel has none of the 32-bit call functions".to_owned());
    }
    Ok(Box::new(links))
}

fn attach_fentry(program: &mut Program) -> Result<Link, String> {
    let attach = |program: &mut Program| -> Result<Link, ProgramError> {
        let program: &mut FEntry = program.try_into()?;
        let id = program.attach()?;
        Ok(Box::new(program.take_link(id)?))
    };
    attach(program).map_err(|error| chain(&error))
}

fn attach_lsm(program: &mut Program) -> Result<(), ProgramError> {
    let program: &mut Lsm = program.try_into()?;
    program.attach()?;
    Ok(())
}

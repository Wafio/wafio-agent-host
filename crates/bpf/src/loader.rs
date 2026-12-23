//! One object file to loaded maps and programs: map sizes, and maps shared with another object through pins that
//! live for one load.
//!
//! Load every program of an object before taking one of its maps: aya writes the map handles into the programs, and a
//! dropped handle leaves a program that names a closed descriptor.

mod firewall;
#[cfg(test)]
pub(crate) mod tests;
mod trace;

use std::{
    error::Error,
    fmt::Write as _,
    fs, io,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
};

use aya::{
    Btf, Ebpf, EbpfError, EbpfLoader,
    maps::MapData,
    programs::{Program, ProgramError},
};

pub(crate) use firewall::{FirewallObjects, load_firewall};
pub(crate) use trace::{SharedMaps, TraceObject, load_lsm, load_trace};

use crate::{DroppedProgram, LoadError, SizedMap, probes};

/// Every name a load pins under the pin directory.
pub(crate) fn pin_names() -> impl Iterator<Item = &'static str> {
    firewall::SHARED.into_iter().chain(trace::SHARED)
}

/// Maps of a loaded object that the next one uses instead of creating its own.
struct Shared<'a> {
    maps: Vec<(&'static str, &'a MapData)>,
    /// On the BPF filesystem; the pins are gone when the load returns.
    pin_dir: &'a Path,
}

struct Pin {
    name: &'static str,
    path: PathBuf,
    max_entries: u32,
}

impl Drop for Pin {
    fn drop(&mut self) {
        match fs::remove_file(&self.path) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => {
                tracing::warn!("remove pin {}: {error}", self.path.display());
            }
            _ => {}
        }
    }
}

fn pin(shared: &Shared<'_>) -> Result<Vec<Pin>, LoadError> {
    let failed = |source| LoadError::PinDir {
        path: shared.pin_dir.to_owned(),
        source,
    };
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true).mode(0o700);
    builder.create(shared.pin_dir).map_err(failed)?;
    let mut pins = Vec::new();
    for &(name, map) in &shared.maps {
        let path = shared.pin_dir.join(name);
        // A pin left by a killed agent would be used instead of the map of this load.
        match fs::remove_file(&path) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(failed(error)),
            _ => {}
        }
        let info = map
            .info()
            .map_err(|error| failed(io::Error::other(chain(&error))))?;
        map.pin(&path).map_err(|error| {
            let reason = chain(&error);
            let hint = "the pin directory must be on a BPF filesystem";
            failed(io::Error::other(format!("{reason} ({hint})")))
        })?;
        pins.push(Pin {
            name,
            path,
            max_entries: info.max_entries(),
        });
    }
    Ok(pins)
}

/// Creates the maps of the object at `path`; its programs are not loaded yet.
fn open(path: &Path, sized: &[SizedMap], shared: Option<Shared<'_>>) -> Result<Ebpf, LoadError> {
    let data = fs::read(path).map_err(|source| LoadError::Read {
        path: path.to_owned(),
        source,
    })?;
    let pins = match &shared {
        Some(shared) => pin(shared)?,
        None => Vec::new(),
    };
    let mut loader = EbpfLoader::new();
    for map in sized {
        loader.map_max_entries(map.name, map.max_entries);
    }
    // A shared map is the first object's, size and all.
    for pin in &pins {
        loader.map_max_entries(pin.name, pin.max_entries);
        loader.map_pin_path(pin.name, pin.path.as_path());
    }
    loader.load(&data).map_err(|error| {
        let (path, reason) = (path.to_owned(), chain(&error));
        match error {
            EbpfError::MapError(_) => LoadError::Maps { path, reason },
            _ => LoadError::Parse { path, reason },
        }
    })
}

/// An error and its causes; aya keeps the kernel's answer in the causes.
pub(crate) fn chain(error: &dyn Error) -> String {
    let mut text = error.to_string();
    let mut cause = error.source();
    while let Some(error) = cause {
        let detail = error.to_string();
        if !text.contains(&detail) {
            let _ = write!(text, ": {detail}");
        }
        cause = error.source();
    }
    text
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Need {
    Required,
    /// A refused program is reported and the object runs without it.
    Optional,
    Skip,
}

/// Loads the programs `need` asks for into the kernel, and returns the optional ones it refused. `btf` is the
/// kernel's, for LSM programs.
fn load_programs(
    object: &mut Ebpf,
    btf: Option<&Btf>,
    need: impl Fn(&str) -> Need,
) -> Result<Vec<DroppedProgram>, LoadError> {
    let mut names: Vec<String> = object.programs().map(|(name, _)| name.to_owned()).collect();
    names.sort_unstable();
    let mut dropped = Vec::new();
    for name in names {
        let need = need(&name);
        let Some(program) = object.program_mut(&name).filter(|_| need != Need::Skip) else {
            continue;
        };
        match load_program(program, probes::lsm_hook(&name).zip(btf)) {
            Ok(()) => {}
            Err(reason) if need == Need::Optional => dropped.push(DroppedProgram { name, reason }),
            Err(reason) => {
                return Err(LoadError::Program {
                    program: name,
                    reason,
                });
            }
        }
    }
    Ok(dropped)
}

fn load_program(program: &mut Program, lsm: Option<(&str, &Btf)>) -> Result<(), String> {
    let loaded = match program {
        Program::Xdp(program) => program.load(),
        Program::SchedClassifier(program) => program.load(),
        Program::TracePoint(program) => program.load(),
        Program::RawTracePoint(program) => program.load(),
        Program::KProbe(program) => program.load(),
        Program::Lsm(program) => {
            let (hook, btf) = lsm.ok_or("an LSM program without a known hook")?;
            program.load(hook, btf)
        }
        _ => return Err("a program of a type the agent does not load".to_owned()),
    };
    loaded.map_err(|error| match error {
        ProgramError::LoadError {
            io_error,
            verifier_log,
        } => format!("{io_error}: {}", tail(&verifier_log.to_string())),
        other => chain(&other),
    })
}

const LOG_LINES: usize = 10;
const LOG_BYTES: usize = 4096;

/// The last lines of a verifier log, where the refusal is.
fn tail(log: &str) -> String {
    let lines: Vec<&str> = log.trim_end().lines().collect();
    let last = lines[lines.len().saturating_sub(LOG_LINES)..].join("\n");
    let start = last.ceil_char_boundary(last.len().saturating_sub(LOG_BYTES));
    last[start..].to_owned()
}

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
    os::{fd::AsFd, unix::fs::DirBuilderExt},
    path::{Path, PathBuf},
};

use aya::{
    Btf, Ebpf, EbpfError, EbpfLoader,
    maps::MapData,
    programs::{Program, ProgramError},
};

pub(crate) use firewall::{FirewallObjects, load_firewall, rearm};
pub(crate) use trace::{SharedMaps, TraceObject, load_lsm, load_trace};

use crate::{DroppedProgram, LoadError, SizedMap, errno_of, map::map_data, probes};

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

fn read(path: &Path) -> Result<Vec<u8>, LoadError> {
    let data = fs::read(path).map_err(|source| LoadError::Read {
        path: path.to_owned(),
        source,
    })?;
    Ok(known_sections(data))
}

/// aya refuses an object with a `kprobe.multi` section. Under the name `kprobe/multi`, of the same length, its programs
/// are plain kprobes. The name is in the string table of the sections and in that of the BTF.
pub(crate) fn known_sections(mut object: Vec<u8>) -> Vec<u8> {
    const UNKNOWN: &[u8] = b"kprobe.multi\0";
    const KNOWN: &[u8] = b"kprobe/multi\0";
    let mut from = 0;
    while let Some(at) = object[from..]
        .windows(UNKNOWN.len())
        .position(|bytes| bytes == UNKNOWN)
    {
        let start = from + at;
        from = start + UNKNOWN.len();
        object[start..from].copy_from_slice(KNOWN);
    }
    object
}

/// A handle of its own on a map of the object, which stays when the object gives the map away. `None` without it.
pub(crate) fn duplicate(
    object: &Ebpf,
    path: &Path,
    name: &str,
) -> Result<Option<MapData>, LoadError> {
    let Some(data) = object.map(name).and_then(map_data) else {
        return Ok(None);
    };
    let failed = |reason, errno| LoadError::Maps {
        path: path.to_owned(),
        reason,
        errno,
    };
    let fd = data
        .fd()
        .as_fd()
        .try_clone_to_owned()
        .map_err(|error| failed(error.to_string(), error.raw_os_error()))?;
    MapData::from_fd(fd)
        .map(Some)
        .map_err(|error| failed(chain(&error), errno_of(&error)))
}

/// Whether the object at `path` has the map.
fn declares(path: &Path, map: &str) -> Result<bool, LoadError> {
    let object = aya_obj::Object::parse(&read(path)?).map_err(|error| LoadError::Parse {
        path: path.to_owned(),
        reason: chain(&error),
        errno: errno_of(&error),
    })?;
    Ok(object.maps.contains_key(map))
}

/// Creates the maps of the object at `path`; its programs are not loaded yet. `globals` are variables the object may
/// lack.
fn open(
    path: &Path,
    sized: &[SizedMap],
    globals: &[(&str, u32)],
    shared: Option<Shared<'_>>,
) -> Result<Ebpf, LoadError> {
    let data = read(path)?;
    let pins = match &shared {
        Some(shared) => pin(shared)?,
        None => Vec::new(),
    };
    let mut loader = EbpfLoader::new();
    for map in sized {
        loader.map_max_entries(map.name, map.max_entries);
    }
    for (name, value) in globals {
        loader.override_global(name, value, false);
    }
    // A shared map is the first object's, size and all.
    for pin in &pins {
        loader.map_max_entries(pin.name, pin.max_entries);
        loader.map_pin_path(pin.name, pin.path.as_path());
    }
    loader.load(&data).map_err(|error| {
        let (path, reason, errno) = (path.to_owned(), chain(&error), errno_of(&error));
        match error {
            EbpfError::MapError(_) => LoadError::Maps {
                path,
                reason,
                errno,
            },
            _ => LoadError::Parse {
                path,
                reason,
                errno,
            },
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
/// kernel's, for the programs that name a kernel function.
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
        let function = probes::lsm_hook(&name).or_else(|| probes::kernel_function(&name));
        match load_program(program, function.zip(btf)) {
            Ok(()) => {}
            Err((reason, _)) if need == Need::Optional => {
                dropped.push(DroppedProgram { name, reason });
            }
            Err((reason, errno)) => {
                return Err(LoadError::Program {
                    program: name,
                    reason,
                    errno,
                });
            }
        }
    }
    Ok(dropped)
}

/// The reason of a refusal and the errno of the kernel.
type Refusal = (String, Option<i32>);

fn load_program(program: &mut Program, function: Option<(&str, &Btf)>) -> Result<(), Refusal> {
    let function = || {
        let missing = "no known kernel function for the program, or no kernel BTF";
        function.ok_or_else(|| (missing.to_owned(), None))
    };
    let loaded = match program {
        Program::Xdp(program) => program.load(),
        Program::SchedClassifier(program) => program.load(),
        Program::TracePoint(program) => program.load(),
        Program::RawTracePoint(program) => program.load(),
        Program::KProbe(program) => program.load(),
        Program::Lsm(program) => {
            let (hook, btf) = function()?;
            program.load(hook, btf)
        }
        Program::FEntry(program) => {
            let (name, btf) = function()?;
            program.load(name, btf)
        }
        Program::FExit(program) => {
            let (name, btf) = function()?;
            program.load(name, btf)
        }
        _ => {
            return Err((
                "a program of a type the agent does not load".to_owned(),
                None,
            ));
        }
    };
    loaded.map_err(|error| {
        let errno = errno_of(&error);
        let reason = match error {
            ProgramError::LoadError {
                io_error,
                verifier_log,
            } => format!("{io_error}: {}", tail(&verifier_log.to_string())),
            other => chain(&other),
        };
        (reason, errno)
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

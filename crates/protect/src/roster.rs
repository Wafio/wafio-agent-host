//! What the settings protect, and whether one process is among it.

use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{OsStr, OsString},
    os::unix::ffi::OsStrExt,
    path::Path,
};

use crate::{
    ProtectSettings,
    defaults::{PROCESS_NAMES, RISKY_NAMES, RISKY_PREFIXES, UNIT_EXES},
    exe_link::ExeLink,
    identity::{Check, Identity},
    leads::Leads,
    settings::{checked_name, checked_path},
};

/// The kernel keeps 15 bytes of a task name.
const COMM_BYTES: usize = 15;

pub(crate) struct Roster {
    /// Basenames of root daemons.
    pub names: BTreeSet<OsString>,
    /// The names and the basenames of the paths as a task name holds them.
    comms: BTreeSet<Vec<u8>>,
    pub exes: BTreeSet<OsString>,
    /// Exe path to the unit it must run in. Kept when the defaults are replaced, so a built-in path that is listed
    /// again still needs its unit.
    pub units: BTreeMap<OsString, String>,
    /// A name counts for binaries below these.
    exe_dirs: Vec<String>,
    replaced: bool,
}

impl Roster {
    /// Refused entries are left out; they can never empty the set.
    pub fn new(settings: &ProtectSettings, exe_dirs: &[String]) -> Self {
        let names = settings
            .names
            .iter()
            .filter_map(|name| checked_name(name).ok());
        let mut names: BTreeSet<OsString> = names.map(OsString::from).collect();
        let exes = settings
            .exe_paths
            .iter()
            .filter_map(|path| checked_path(path.to_str()?).ok().map(OsString::from));
        let mut exes: BTreeSet<OsString> = exes.collect();
        let replaced = settings.replace_defaults && !(names.is_empty() && exes.is_empty());
        if !replaced {
            names.extend(PROCESS_NAMES.map(OsString::from));
            exes.extend(UNIT_EXES.map(|(path, _)| OsString::from(path)));
        }
        let basenames = exes.iter().filter_map(|path| Path::new(path).file_name());
        let comms = names
            .iter()
            .map(OsString::as_os_str)
            .chain(basenames)
            .map(|name| name.as_bytes().iter().copied().take(COMM_BYTES).collect())
            .collect();
        Self {
            names,
            comms,
            exes,
            units: UNIT_EXES
                .map(|(path, unit)| (OsString::from(path), unit.to_owned()))
                .into(),
            exe_dirs: exe_dirs.to_vec(),
            replaced,
        }
    }

    /// Configured paths bound to no unit: whoever can run one is exempt from Kill.
    pub fn unbound_paths(&self) -> impl Iterator<Item = &OsStr> {
        let paths = self.exes.iter().map(OsString::as_os_str);
        paths.filter(|&path| !self.units.contains_key(path))
    }

    pub fn has_comm(&self, comm: &[u8]) -> bool {
        !comm.is_empty() && self.comms.contains(comm)
    }

    /// Whether the path could be protected at all, so the costlier reads are skipped for every other process.
    pub fn is_candidate(&self, exe: &OsStr) -> bool {
        self.exes.contains(exe) || self.is_daemon_path(exe)
    }

    /// A protected name in a system directory.
    fn is_daemon_path(&self, exe: &OsStr) -> bool {
        let named = Path::new(exe)
            .file_name()
            .is_some_and(|name| self.names.contains(name));
        named
            && self
                .exe_dirs
                .iter()
                .any(|dir| exe.as_bytes().starts_with(dir.as_bytes()))
    }

    /// Why the process is protected, or `None`. Every check that fails or cannot be made refuses: the protection
    /// keeps host daemons alive and must not become a way for the targets of a kill policy to exempt themselves.
    pub fn judge(&self, identity: &Identity) -> Option<String> {
        let Some(link) = &identity.exe else {
            return self.judge_without_exe(identity);
        };
        let ExeLink { path, deleted } = ExeLink::parse(link);
        let configured = self.exes.contains(&path);
        if !configured && !self.is_daemon_path(&path) || identity.preload {
            return None;
        }
        // Only root can trace a root process; any other may be traced by its account. Only a tracer attached now shows,
        // and one that root attaches to a service account counts too.
        if identity.traced && identity.root_uids != Check::Yes {
            return None;
        }
        let unit = self.units.get(&path);
        // Nothing is at the path to compare with. A unit may give its process a namespace of its own, and the unit
        // check below decides for those.
        if deleted && unit.is_none() && identity.host_mnt_ns != Check::Yes {
            return None;
        }
        if identity.host_exe != Check::Yes {
            return None;
        }
        if let Some(unit) = unit {
            let cgroup = identity.cgroup.as_deref()?;
            if cgroup.strip_prefix("/system.slice/") != Some(unit.as_str()) {
                return None;
            }
        }
        let shown = Path::new(&path).display();
        if configured {
            return Some(format!("protected executable {shown}"));
        }
        (identity.root_uids == Check::Yes).then(|| format!("protected system process {shown}"))
    }

    /// The name decides only for a kernel thread of the host. Anything else without an exe chose its own name: an
    /// exited leader whose live threads renamed themselves would join the set by it.
    fn judge_without_exe(&self, identity: &Identity) -> Option<String> {
        let comm = identity
            .comm
            .split(|&byte| byte == 0)
            .next()
            .unwrap_or_default();
        let kernel_thread =
            identity.kernel_thread == Check::Yes && identity.host_mnt_ns == Check::Yes;
        (kernel_thread && self.has_comm(comm))
            .then(|| format!("protected kernel thread {}", String::from_utf8_lossy(comm)))
    }

    /// The effective settings, for the log at the start.
    pub fn summary(&self) -> String {
        let join = |set: &BTreeSet<OsString>| {
            let items: Vec<_> = set.iter().map(|item| item.to_string_lossy()).collect();
            items.join(",")
        };
        format!(
            "names=[{}] exe_paths=[{}] builtin_defaults={}",
            join(&self.names),
            join(&self.exes),
            if self.replaced { "replaced" } else { "merged" }
        )
    }

    /// Entries that name a shell, an interpreter or a multi-call binary, also through a link.
    pub fn risky(&self, leads: &Leads) -> Vec<String> {
        let names = self.names.iter().filter(|name| is_risky(name));
        let paths = self.exes.iter().filter(|path| is_risky_path(path));
        let mut risky: Vec<String> = names
            .chain(paths)
            .map(|entry| entry.to_string_lossy().into_owned())
            .collect();
        for (path, target) in leads.targets() {
            if is_risky_path(target) && !is_risky_path(path) {
                let (path, target) = (path.to_string_lossy(), target.to_string_lossy());
                risky.push(format!("{path}->{target}"));
            }
        }
        risky.sort_unstable();
        risky
    }
}

fn is_risky_path(path: &OsStr) -> bool {
    Path::new(path).file_name().is_some_and(is_risky)
}

fn is_risky(name: &OsStr) -> bool {
    let name = name.to_string_lossy().to_lowercase();
    RISKY_NAMES.contains(&name.as_str())
        || RISKY_PREFIXES.iter().any(|prefix| {
            name.strip_prefix(prefix)
                .is_some_and(|version| version.chars().all(|c| c.is_ascii_digit() || c == '.'))
        })
}

/// The warning about [`Roster::risky`] entries.
pub(crate) fn risky_warning(risky: &[String]) -> Option<String> {
    (!risky.is_empty()).then(|| {
        format!(
            "WARNING protected-process set includes shells/interpreters [{}]: every process running them is exempt \
             from Kill enforcement (any user for a path, root for a name); protect the daemon's own binary path \
             instead",
            risky.join(",")
        )
    })
}

#[cfg(test)]
mod tests;

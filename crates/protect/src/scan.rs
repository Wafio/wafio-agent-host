//! One pass over /proc for the protected processes, and the second look at one before the kernel keeps it.

use std::{collections::BTreeSet, ffi::OsString, fs::read_dir, io, path::Path};

use wafio_host_bpf::abi::{PROTECT_ROOT, ProtectedImage};

use crate::{
    exe_link::ExeLink,
    host::Host,
    identity::{self, Check},
    image,
    leads::Leads,
    procfs,
    roster::Roster,
    trust::FileInfo,
};

/// A protected process as one scan verified it.
#[derive(Clone, Debug)]
pub(crate) struct Verified {
    pub tgid: u32,
    /// So a reused id never inherits the protection.
    pub start_ticks: u64,
    /// Matched by a configured path, which needs no root.
    pub configured: bool,
    /// The unit the path is bound to.
    pub unit: Option<String>,
    /// Basename of the executable.
    pub name: OsString,
    /// The image it ran. The id and the start time survive an exec, so a later read counts only if it is this file.
    pub file: Option<FileInfo>,
}

impl Verified {
    /// The entry for the file it runs, on the condition that matched it.
    pub fn image(&self) -> Option<ProtectedImage> {
        match &self.unit {
            Some(unit) => image::of_unit(unit),
            None if self.configured => Some(image::of_path()),
            None => Some(image::of_name(&self.name.to_string_lossy())),
        }
    }
}

#[derive(Default)]
pub(crate) struct Scan {
    pub found: Vec<Verified>,
    /// What others can write under a process that would be protected otherwise, or above a configured path.
    pub untrusted: BTreeSet<OsString>,
}

/// Init and the agent are left out: the kernel guards them already. An entry that cannot be read is skipped, and
/// the check at kill time still covers that process.
pub(crate) fn scan(
    host: &Host,
    roster: &Roster,
    leads: &Leads,
    agent_pid: u32,
) -> io::Result<Scan> {
    let processes = read_dir(&host.proc_root).map_err(|error| {
        let message = format!("open {}: {error}", host.proc_root.display());
        io::Error::new(error.kind(), message)
    })?;
    let mut pids = Vec::new();
    for entry in processes {
        let pid: Option<u32> = entry?
            .file_name()
            .to_str()
            .and_then(|name| name.parse().ok());
        pids.extend(pid.filter(|&pid| pid > 1 && pid != agent_pid));
    }
    pids.sort_unstable();
    let mut scan = Scan::default();
    for pid in pids {
        examine(host, roster, leads, pid, &mut scan);
    }
    scan.untrusted.extend(leads.untrusted.iter().cloned());
    Ok(scan)
}

fn examine(host: &Host, roster: &Roster, leads: &Leads, pid: u32, scan: &mut Scan) {
    let mut identity = identity::read(host, roster, leads, pid);
    // Only a verified host binary enters the kernel set, whose entries also mark events as verified. A kernel
    // thread cannot be signalled anyway.
    let Some(link) = &identity.exe else {
        return;
    };
    let exe = ExeLink::parse(link).path;
    if roster.judge(&identity).is_none() {
        if let Some(untrusted) = identity.untrusted.take() {
            identity.host_exe = Check::Yes;
            if roster.judge(&identity).is_some() {
                scan.untrusted.insert(untrusted);
            }
        }
        return;
    }
    let Some(start_ticks) = procfs::start_ticks(&host.pid_dir(pid)) else {
        return;
    };
    scan.found.push(Verified {
        tgid: pid,
        start_ticks,
        configured: roster.exes.contains(&exe),
        unit: roster.units.get(&exe).cloned(),
        name: Path::new(&exe).file_name().unwrap_or_default().into(),
        file: identity.image,
    });
}

/// Whether the process still is what the scan verified: same start time and image. A match by name also needs root
/// still, unless its parent is init, where the exit of setuid leaves the entry to the exec.
pub(crate) fn still_runs(host: &Host, process: &Verified) -> bool {
    let dir = host.pid_dir(process.tgid);
    if procfs::start_ticks(&dir) != Some(process.start_ticks) {
        return false;
    }
    let running = FileInfo::of_path(&dir.join("exe"));
    if !running
        .zip(process.file)
        .is_some_and(|(now, then)| now.same_file(&then))
    {
        return false;
    }
    // Any user, a unit, or a program that switches the user itself.
    if process
        .image()
        .is_some_and(|image| image.flags & !PROTECT_ROOT != 0)
    {
        return true;
    }
    procfs::root_uids(&dir) == Check::Yes || procfs::parent_is_init(&dir)
}

#[cfg(test)]
mod tests;

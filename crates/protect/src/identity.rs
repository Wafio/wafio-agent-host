//! Reads who a process is from /proc: its file, owner, unit and namespaces.

use std::ffi::OsString;

use crate::{
    cgroup, exe_link::ExeLink, host::Host, host_exe, leads::Leads, procfs, roster::Roster,
    trust::FileInfo,
};

/// A check that could not be made is neither a pass nor a fail.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Check {
    #[default]
    Unknown,
    Yes,
    No,
}

impl From<bool> for Check {
    fn from(passed: bool) -> Self {
        if passed { Self::Yes } else { Self::No }
    }
}

/// The name and the exe link are read for every process, the rest only for one that could be protected.
#[derive(Debug, Default)]
pub(crate) struct Identity {
    /// The link text, or the configured path it is the target of.
    pub exe: Option<OsString>,
    pub comm: Vec<u8>,
    pub host_exe: Check,
    /// In init's mount namespace.
    pub host_mnt_ns: Check,
    pub root_uids: Check,
    pub preload: bool,
    pub traced: bool,
    pub kernel_thread: Check,
    pub cgroup: Option<String>,
    /// What an account other than root can write under the image it runs.
    pub untrusted: Option<OsString>,
    pub image: Option<FileInfo>,
}

pub(crate) fn read(host: &Host, roster: &Roster, leads: &Leads, pid: u32) -> Identity {
    let dir = host.pid_dir(pid);
    let link = procfs::exe_link(&dir);
    let mut identity = Identity {
        exe: link.clone().map(|link| leads.configured_link(link)),
        comm: procfs::comm(&dir),
        ..Identity::default()
    };
    let mount_namespace =
        || procfs::same_namespace(&dir.join("ns/mnt"), &host.proc_root.join("1/ns/mnt"));
    let (Some(link), Some(exe)) = (link, identity.exe.as_deref().map(ExeLink::parse)) else {
        // Kernel threads and exiting processes: only a protected name is worth the further reads.
        if roster.has_comm(&identity.comm) {
            identity.host_mnt_ns = mount_namespace();
            identity.kernel_thread = procfs::kernel_thread(&dir);
        }
        return identity;
    };
    if !roster.is_candidate(&exe.path) {
        return identity;
    }
    identity.host_mnt_ns = mount_namespace();
    let walk = leads.walk_of(roster, &exe.path);
    let verified_before = |file: &FileInfo| leads.seen.holds(&exe.path, file);
    let checked = host_exe::check(host, &dir, &link, walk, verified_before);
    identity.host_exe = checked.verdict;
    identity.untrusted = checked.untrusted;
    identity.image = checked.image;
    identity.root_uids = procfs::root_uids(&dir);
    identity.preload = procfs::loader_injection(&dir);
    identity.traced = procfs::traced(&dir);
    identity.cgroup = roster
        .units
        .get(&exe.path)
        .and_then(|unit| cgroup::of_process(&host.proc_root, pid, unit));
    identity
}

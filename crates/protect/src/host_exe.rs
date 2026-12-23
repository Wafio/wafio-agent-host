//! Whether the image a process runs is the host's own file at the path its link names, somewhere only root could
//! have put it. A path alone is no identity: a container's `/usr/sbin/sshd` is whatever the image put there.

use std::{
    ffi::{OsStr, OsString},
    os::unix::ffi::OsStrExt,
    path::Path,
};

use crate::{exe_link::ExeLink, host::Host, identity::Check, leads::ExeWalk, trust::FileInfo};

#[derive(Debug, Default)]
pub(crate) struct HostExe {
    pub verdict: Check,
    /// What an account other than root can write, when that is why the answer is no.
    pub untrusted: Option<OsString>,
    /// The image that was judged: a later read is the same file only if the process did not exec in between.
    pub image: Option<FileInfo>,
}

/// `walk` is that of the configured path the process is matched by, `None` for a match by name. A configured path
/// is judged by its walk alone: a directory above it that others can write could show the agent a view of the path
/// that root never made.
pub(crate) fn check(
    host: &Host,
    dir: &Path,
    link: &OsStr,
    walk: Option<&ExeWalk>,
    verified_before: impl Fn(&FileInfo) -> bool,
) -> HostExe {
    let Some(running) = FileInfo::of_running(&dir.join("exe")) else {
        return HostExe::default();
    };
    let exe = ExeLink::parse(link);
    // The mark in the link's text alone is no proof that the image was replaced.
    let replaced = exe.deleted && (running.is_unlinked() || verified_before(&running));
    let compared = match walk {
        Some(walk) => against_walk(host, &running, link, &exe, replaced, walk),
        None => against_path(host, &running, link, &exe, replaced),
    };
    let (verdict, untrusted) = match compared {
        Ok(()) => (Check::Yes, None),
        Err(untrusted) => (Check::No, untrusted),
    };
    HostExe {
        verdict,
        untrusted,
        image: Some(running),
    }
}

/// A replaced image has no file at its path to compare with: it must be on the filesystem of the directory the path
/// names, and have no name left or be one a refresh verified there.
fn against_path(
    host: &Host,
    running: &FileInfo,
    link: &OsStr,
    exe: &ExeLink,
    replaced: bool,
) -> Result<(), Option<OsString>> {
    let relative = exe.path.as_bytes();
    let relative = OsStr::from_bytes(relative.strip_prefix(b"/").unwrap_or(relative));
    let path = host.init_root().join(relative);
    let parent = path.parent().and_then(FileInfo::of_path).ok_or(None)?;
    let same = if exe.deleted {
        replaced && running.same_device(&parent)
    } else {
        FileInfo::of_path(&path).is_some_and(|file| file.same_file(running))
    };
    if !same {
        return Err(None);
    }
    if !host.trust.file(running) {
        return Err(Some(link.to_owned()));
    }
    if !host.trust.file(&parent) {
        return Err(Path::new(&exe.path).parent().map(Into::into));
    }
    Ok(())
}

fn against_walk(
    host: &Host,
    running: &FileInfo,
    link: &OsStr,
    exe: &ExeLink,
    replaced: bool,
    walk: &ExeWalk,
) -> Result<(), Option<OsString>> {
    if !exe.deleted {
        let file = walk.file.ok_or_else(|| walk.untrusted.clone())?;
        return running.same_file(&file).then_some(()).ok_or(None);
    }
    let dir = walk.dir.ok_or_else(|| walk.dir_stop.clone())?;
    if !replaced || !running.same_device(&dir) {
        return Err(None);
    }
    host.trust
        .file(running)
        .then_some(())
        .ok_or_else(|| Some(link.to_owned()))
}

#[cfg(test)]
mod tests;

//! Resolves a relative path with the directory of its process, while the process still runs.
//!
//! The kernel reports the text of the call. Rules compare absolute paths, so absolute ones are cleaned, as text, and
//! relative ones are joined with the directory they are relative to.

use std::{borrow::Cow, os::unix::ffi::OsStrExt, path::PathBuf};

use wafio_host_model::trace::{EventKind, Severity, TraceEvent};

use crate::text::lossy;

#[cfg(test)]
mod tests;

/// `AT_FDCWD`, as a hook stores a directory descriptor in a 32-bit field.
pub(crate) const AT_FDCWD: u32 = 0xFFFF_FF9C;
const O_ACCMODE: u32 = 3;
const O_TRUNC: u32 = 0o1000;

/// The directories of a process that still runs.
pub(crate) trait ProcDirs: Send + Sync {
    fn cwd(&self, pid: u32) -> Option<PathBuf>;
    /// What the descriptor points to: for a directory its path.
    fn fd(&self, pid: u32, fd: u32) -> Option<PathBuf>;
}

pub(crate) struct Proc;

impl ProcDirs for Proc {
    fn cwd(&self, pid: u32) -> Option<PathBuf> {
        std::fs::read_link(format!("/proc/{pid}/cwd")).ok()
    }

    fn fd(&self, pid: u32, fd: u32) -> Option<PathBuf> {
        std::fs::read_link(format!("/proc/{pid}/fd/{fd}")).ok()
    }
}

/// The directory descriptors a record holds. `None` is the working directory, or a descriptor the hook does not
/// record.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Dirfds {
    /// Of `filename`.
    file: Option<u32>,
    /// Of the new name of a rename.
    args: Option<u32>,
}

impl Dirfds {
    /// `marked` says that a rename recorded its two descriptors, the new one in `aux`, and a chown its own there.
    pub(crate) fn of(kind: u32, detail: u32, aux: u32, marked: bool) -> Self {
        let held = |fd: u32| (fd != AT_FDCWD).then_some(fd);
        let file = |fd| Self {
            file: held(fd),
            args: None,
        };
        match kind {
            EventKind::OPENAT | EventKind::UNLINK | EventKind::CHMOD | EventKind::EXECVEAT => {
                file(detail)
            }
            EventKind::CHOWN if marked => file(aux),
            EventKind::RENAME if marked => Self {
                file: held(detail),
                args: held(aux),
            },
            _ => Self::default(),
        }
    }
}

/// Where the relative paths of an event start, as its record says.
#[derive(Debug, Default)]
pub(crate) struct Origin {
    pub(crate) dirfds: Dirfds,
    /// The directory the kernel read during the call; of a rename, that of the new name.
    pub(crate) recorded: Option<String>,
    /// The old name of a rename starts from `recorded` too.
    pub(crate) recorded_for_both: bool,
    /// `filename` is the text of a symlink, which starts at the link and not where the process is.
    pub(crate) symlink: bool,
}

/// Makes the paths of the event say what the kernel acted on, and raises an open of a sensitive file.
pub(crate) fn resolve(event: &mut TraceEvent, origin: &Origin, dirs: &dyn ProcDirs) {
    let exec = matches!(event.kind, EventKind::EXECVE | EventKind::EXECVEAT);
    let file_event = matches!(
        event.kind,
        EventKind::OPENAT
            | EventKind::UNLINK
            | EventKind::RENAME
            | EventKind::CHMOD
            | EventKind::CHOWN
    );
    if !file_event && !exec {
        return;
    }
    clean_in_place(&mut event.filename);
    if event.kind == EventKind::RENAME {
        clean_in_place(&mut event.args);
    }
    if exec {
        note_exec_directory(event, origin, dirs);
        return;
    }
    let floor = relative_floor(&event.filename, event.flags);
    // The text of a symlink stays out of the joins.
    let text = origin.symlink.then(|| std::mem::take(&mut event.filename));
    join_recorded(event, origin);
    join_directories(event, origin.dirfds, dirs);
    if let Some(text) = text {
        let link = event
            .args
            .rsplit_once('/')
            .filter(|_| event.args.starts_with('/'));
        event.filename = match link {
            Some((parent, _)) if relative(&text) => join(parent, &text),
            _ => text,
        };
    }
    if event.kind == EventKind::OPENAT {
        let graded = sensitivity(&event.filename, event.flags).max(floor);
        event.severity = event.severity.max(graded);
    }
}

/// `filename` of an exec stays as the process wrote it; `cwd` says where it starts.
fn note_exec_directory(event: &mut TraceEvent, origin: &Origin, dirs: &dyn ProcDirs) {
    if !relative(&event.filename) {
        return;
    }
    let dir = match (&origin.recorded, origin.dirfds.file) {
        (Some(recorded), _) => Some(recorded.clone()),
        (None, Some(fd)) => directory(dirs.fd(event.pid, fd)),
        (None, None) => directory(dirs.cwd(event.pid)),
    };
    if let Some(dir) = dir {
        event.cwd = dir.into();
    }
}

fn join_recorded(event: &mut TraceEvent, origin: &Origin) {
    let Some(dir) = &origin.recorded else {
        return;
    };
    if event.kind == EventKind::RENAME {
        if relative(&event.args) {
            event.args = join(dir, &event.args);
        }
        if !origin.recorded_for_both {
            return;
        }
    }
    if relative(&event.filename) {
        event.filename = join(dir, &event.filename);
        event.cwd = dir.as_str().into();
    }
}

fn relative(path: &str) -> bool {
    !path.is_empty() && !path.starts_with('/')
}

fn join_directories(event: &mut TraceEvent, dirfds: Dirfds, dirs: &dyn ProcDirs) {
    let pid = event.pid;
    let mut file_waits = relative(&event.filename);
    let mut args_wait = event.kind == EventKind::RENAME && relative(&event.args);
    if let Some(fd) = dirfds.file.filter(|_| file_waits) {
        file_waits = false;
        match directory(dirs.fd(pid, fd)) {
            Some(dir) => {
                event.filename = join(&dir, &event.filename);
                event.cwd = dir.into();
            }
            None => event.path_unresolved = true,
        }
    }
    if let Some(fd) = dirfds.args.filter(|_| args_wait) {
        args_wait = false;
        match directory(dirs.fd(pid, fd)) {
            Some(dir) => event.args = join(&dir, &event.args),
            None => event.path_unresolved = true,
        }
    }
    if !file_waits && !args_wait {
        return;
    }
    let Some(cwd) = directory(dirs.cwd(pid)) else {
        event.path_unresolved = true;
        return;
    };
    if file_waits {
        event.filename = join(&cwd, &event.filename);
    }
    if args_wait {
        event.args = join(&cwd, &event.args);
    }
    event.cwd = cwd.into();
}

/// A link that still leads to a path: not a socket, an anonymous inode or a deleted directory.
pub(crate) fn directory(link: Option<PathBuf>) -> Option<String> {
    let link = link?;
    let path = lossy(link.as_os_str().as_bytes());
    (path.starts_with('/') && !path.ends_with(" (deleted)")).then(|| clean(&path).into_owned())
}

fn join(directory: &str, name: &str) -> Box<str> {
    clean(&format!("{directory}/{name}")).into()
}

fn clean_in_place(path: &mut Box<str>) {
    if !path.starts_with('/') {
        return;
    }
    if let Cow::Owned(cleaned) = clean(path) {
        *path = cleaned.into();
    }
}

/// Removes `.`, `..` and empty components of an absolute path, as text.
fn clean(path: &str) -> Cow<'_, str> {
    let untidy = |part: &str| matches!(part, "" | "." | "..");
    if !path.split('/').skip(1).any(untidy) {
        return Cow::Borrowed(path);
    }
    let mut parts = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            name => parts.push(name),
        }
    }
    Cow::Owned(format!("/{}", parts.join("/")))
}

/// How the `openat` hook grades an exact path. It compares the raw text, so another spelling of the same file gets its
/// grade here.
fn sensitivity(path: &str, flags: u32) -> Severity {
    let access = flags & O_ACCMODE;
    let modifies = access != 0 || flags & O_TRUNC != 0;
    let account =
        matches!(path, "/etc/passwd" | "/etc/sudoers") || path.starts_with("/etc/sudoers.d/");
    if path == "/etc/shadow" || (modifies && account) {
        Severity::High
    } else if access != 0 && (path.starts_with("/proc/") || path.starts_with("/sys/")) {
        Severity::Medium
    } else {
        Severity::Info
    }
}

/// The least grade of an open by a relative path, wherever it resolves: the directory is read after the call, so a
/// `chdir` or a reused descriptor can move a sensitive name somewhere harmless.
fn relative_floor(raw: &str, flags: u32) -> Severity {
    if !relative(raw) {
        return Severity::Info;
    }
    let modifies = flags & O_ACCMODE != 0 || flags & O_TRUNC != 0;
    let name = raw.trim_end_matches('/').rsplit('/').next();
    match name.unwrap_or(raw) {
        "shadow" | "gshadow" | "master.passwd" => Severity::Medium,
        "passwd" | "sudoers" if modifies => Severity::Medium,
        _ => Severity::Info,
    }
}

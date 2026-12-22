//! Walks a path from the root and accepts it only when no account but root can change any part of it.

use std::{
    collections::VecDeque,
    ffi::{OsStr, OsString},
    os::{
        fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd},
        unix::ffi::{OsStrExt, OsStringExt},
    },
    path::Path,
};

use rustix::{
    fs::{
        AtFlags, FileType, Mode, OFlags, ResolveFlags, Statx, StatxFlags, open, openat, openat2,
        readlinkat, statx,
    },
    io::{Errno, fcntl_dupfd_cloexec},
};

use crate::{host::Host, trust::Trust};

/// As many links as the kernel's own walk follows.
const MAX_LINKS: usize = 40;
const PATH_MAX: usize = 4096;
/// Never blocks on a FIFO or a terminal that was put at a path.
const READ: OFlags = OFlags::RDONLY
    .union(OFlags::CLOEXEC)
    .union(OFlags::NONBLOCK)
    .union(OFlags::NOCTTY);

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum WalkError {
    /// The first directory or file on the way that an account other than root can write.
    Untrusted(OsString),
    /// The path leads nowhere.
    Failed(Errno),
}

impl From<Errno> for WalkError {
    fn from(errno: Errno) -> Self {
        Self::Failed(errno)
    }
}

struct Entered {
    fd: OwnedFd,
    name: Vec<u8>,
    trusted: bool,
}

struct Walk<'a> {
    trust: &'a Trust,
    root: Entered,
    below: Vec<Entered>,
    /// Where the walk stopped being trusted. It goes on, to learn whether the path leads anywhere.
    stop: Option<OsString>,
}

/// Resolves `path` inside `root` one part at a time and returns an `O_PATH` descriptor of what it leads to, with
/// where that is (no link left in it). Every directory a part is looked up in must be root's alone, the ones that
/// hold a link included, and so must the file at the end.
pub(crate) fn walk(
    trust: &Trust,
    root: BorrowedFd<'_>,
    path: &OsStr,
) -> Result<(OwnedFd, OsString), WalkError> {
    let mut walk = Walk::new(trust, root)?;
    let mut todo: VecDeque<Vec<u8>> = parts(path.as_bytes()).collect();
    let mut links = 0;
    while let Some(name) = todo.pop_front() {
        if name == b".." {
            walk.below.pop();
            continue;
        }
        walk.note_stop();
        let flags = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let fd = openat(
            &walk.current().fd,
            OsStr::from_bytes(&name),
            flags,
            Mode::empty(),
        )?;
        let st = stat_entry(fd.as_fd())?;
        match FileType::from_raw_mode(st.stx_mode.into()) {
            FileType::Symlink => {
                links += 1;
                if links > MAX_LINKS {
                    return Err(Errno::LOOP.into());
                }
                let target = link_target(fd.as_fd())?;
                if target.starts_with(b"/") {
                    walk.below.clear();
                }
                for part in parts(&target).collect::<Vec<_>>().into_iter().rev() {
                    todo.push_front(part);
                }
            }
            FileType::Directory if !todo.is_empty() => walk.enter(fd, name, &st),
            _ if !todo.is_empty() => return Err(Errno::NOTDIR.into()),
            _ => return walk.end_at(fd, &name, &st),
        }
    }
    walk.end_here()
}

impl<'a> Walk<'a> {
    fn new(trust: &'a Trust, root: BorrowedFd<'_>) -> Result<Self, Errno> {
        let fd = fcntl_dupfd_cloexec(root, 0)?;
        let st = stat_entry(fd.as_fd())?;
        let trusted = trust.entry(fd.as_fd(), st.stx_uid, st.stx_mode.into());
        Ok(Self {
            trust,
            root: Entered {
                fd,
                name: Vec::new(),
                trusted,
            },
            below: Vec::new(),
            stop: None,
        })
    }

    fn current(&self) -> &Entered {
        self.below.last().unwrap_or(&self.root)
    }

    fn path_of(&self, name: Option<&[u8]>) -> OsString {
        let names: Vec<&[u8]> = self
            .below
            .iter()
            .map(|entered| entered.name.as_slice())
            .chain(name)
            .collect();
        OsString::from_vec([b"/".as_slice(), &names.join(&b'/')].concat())
    }

    fn note_stop(&mut self) {
        if self.stop.is_none() && !self.current().trusted {
            self.stop = Some(self.path_of(None));
        }
    }

    fn enter(&mut self, fd: OwnedFd, name: Vec<u8>, st: &Statx) {
        let trusted = self.trust.entry(fd.as_fd(), st.stx_uid, st.stx_mode.into());
        self.below.push(Entered { fd, name, trusted });
    }

    fn end_at(
        self,
        fd: OwnedFd,
        name: &[u8],
        st: &Statx,
    ) -> Result<(OwnedFd, OsString), WalkError> {
        let here = self.path_of(Some(name));
        let trusted = self.trust.entry(fd.as_fd(), st.stx_uid, st.stx_mode.into());
        match self.stop {
            Some(stop) => Err(WalkError::Untrusted(stop)),
            None if !trusted => Err(WalkError::Untrusted(here)),
            None => Ok((fd, here)),
        }
    }

    /// For a path that named the root or ended in `..`: the directory it stands in.
    fn end_here(mut self) -> Result<(OwnedFd, OsString), WalkError> {
        self.note_stop();
        let here = self.path_of(None);
        match self.stop {
            Some(stop) => Err(WalkError::Untrusted(stop)),
            None => {
                let current = self.below.last().unwrap_or(&self.root);
                Ok((fcntl_dupfd_cloexec(&current.fd, 0)?, here))
            }
        }
    }
}

/// The parts of a path, without the empty and `.` ones.
fn parts(path: &[u8]) -> impl Iterator<Item = Vec<u8>> + '_ {
    path.split(|&byte| byte == b'/')
        .filter(|part| !part.is_empty() && *part != b".")
        .map(<[u8]>::to_vec)
}

fn stat_entry(fd: BorrowedFd<'_>) -> Result<Statx, Errno> {
    let wanted = StatxFlags::TYPE | StatxFlags::MODE | StatxFlags::UID;
    let st = statx(fd, "", AtFlags::EMPTY_PATH, wanted)?;
    if StatxFlags::from_bits_retain(st.stx_mask).contains(wanted) {
        Ok(st)
    } else {
        Err(Errno::OPNOTSUPP)
    }
}

/// The target of a link held open with `O_PATH | O_NOFOLLOW`.
fn link_target(fd: BorrowedFd<'_>) -> Result<Vec<u8>, Errno> {
    let target = readlinkat(fd, "", Vec::new())?.into_bytes();
    match target.len() {
        0 => Err(Errno::NOENT),
        length if length >= PATH_MAX => Err(Errno::NAMETOOLONG),
        _ => Ok(target),
    }
}

/// An `O_PATH` descriptor of the directory at `path` inside `root`, with no link anywhere in the path: `..` and an
/// absolute target stop at that root.
pub(crate) fn open_dir_without_links(
    use_openat2: bool,
    root: BorrowedFd<'_>,
    path: &Path,
) -> Result<OwnedFd, Errno> {
    let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC;
    if use_openat2 {
        let resolve = ResolveFlags::IN_ROOT | ResolveFlags::NO_SYMLINKS;
        match openat2(root, path, flags, Mode::empty(), resolve) {
            // Missing before Linux 5.6, or refused by a seccomp filter.
            Err(Errno::NOSYS | Errno::PERM) => {}
            opened => return opened,
        }
    }
    let mut dir = fcntl_dupfd_cloexec(root, 0)?;
    for name in path.as_os_str().as_bytes().split(|&byte| byte == b'/') {
        match name {
            b"" => {}
            b"." | b".." => return Err(Errno::INVAL),
            _ => {
                let name = OsStr::from_bytes(name);
                dir = openat(&dir, name, flags | OFlags::NOFOLLOW, Mode::empty())?;
            }
        }
    }
    Ok(dir)
}

/// The directory at `path` inside `root`, when only root can write in it: anyone else who can write there can
/// rename a file of their own over a trusted one. `follow_links` resolves it by [`walk`], which asks the same of
/// every directory above; without it no link is allowed.
pub(crate) fn trusted_dir(
    host: &Host,
    root: BorrowedFd<'_>,
    path: &Path,
    follow_links: bool,
) -> Option<OwnedFd> {
    let fd = if follow_links {
        walk(&host.trust, root, path.as_os_str()).ok()?.0
    } else {
        open_dir_without_links(host.openat2, root, path).ok()?
    };
    let st = stat_entry(fd.as_fd()).ok()?;
    let directory = FileType::from_raw_mode(st.stx_mode.into()) == FileType::Directory;
    let trusted = host.trust.owner_mode(st.stx_uid, st.stx_mode.into());
    (directory && trusted).then_some(fd)
}

/// The file at `path` inside `root`, open for reading, when it and the way to it are trusted. Without
/// `follow_links` the file also really lives in the directory the path names.
pub(crate) fn open_trusted(
    host: &Host,
    root: BorrowedFd<'_>,
    path: &Path,
    follow_links: bool,
) -> Option<OwnedFd> {
    if follow_links {
        let (file, _) = walk(&host.trust, root, path.as_os_str()).ok()?;
        return open_file(format!("/proc/self/fd/{}", file.as_raw_fd()).as_ref());
    }
    let dir = trusted_dir(host, root, path.parent()?, false)?;
    openat(
        &dir,
        path.file_name()?,
        READ | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .ok()
}

/// Opens what a descriptor path under /proc leads to: the exe of a process, a file init holds open.
pub(crate) fn open_file(path: &Path) -> Option<OwnedFd> {
    open(path, READ, Mode::empty()).ok()
}

#[cfg(test)]
mod tests;

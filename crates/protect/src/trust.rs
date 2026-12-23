//! Who may have written a file: only one that no account but root can change is worth protecting.

use std::{os::fd::BorrowedFd, path::Path};

use rustix::fs::{AtFlags, CWD, Statx, StatxFlags, statx};

#[derive(Debug)]
pub(crate) struct Trust {
    /// Owner of every trusted file and directory.
    pub uid: u32,
    /// Real paths the walk takes as root's: tests build their trees below directories anyone can write.
    #[cfg(test)]
    pub assumed: Vec<std::path::PathBuf>,
}

impl Trust {
    pub fn root() -> Self {
        Self {
            uid: 0,
            #[cfg(test)]
            assumed: Vec::new(),
        }
    }

    /// Owned by root and writable by neither its group nor others: whoever can write a file or its directory can
    /// put a binary of their own there.
    pub fn owner_mode(&self, uid: u32, mode: u32) -> bool {
        uid == self.uid && mode & 0o022 == 0
    }

    pub fn file(&self, info: &FileInfo) -> bool {
        self.owner_mode(info.uid, info.mode & 0o777)
    }

    /// [`Trust::owner_mode`] for an entry the walk holds open.
    pub fn entry(&self, fd: BorrowedFd<'_>, uid: u32, mode: u32) -> bool {
        #[cfg(test)]
        if !self.assumed.is_empty() {
            use std::os::fd::AsRawFd;
            let real = std::fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd()));
            if real.is_ok_and(|real| self.assumed.contains(&real)) {
                return true;
            }
        }
        let _ = fd;
        self.owner_mode(uid, mode)
    }
}

/// What tells two files apart, and who may have written one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FileInfo {
    device: (u32, u32),
    inode: u64,
    pub uid: u32,
    pub mode: u32,
    links: u32,
}

impl FileInfo {
    const FIELDS: StatxFlags = StatxFlags::MODE
        .union(StatxFlags::UID)
        .union(StatxFlags::INO)
        .union(StatxFlags::NLINK);

    /// Follows links, the magic link `/proc/<pid>/exe` to the running file included.
    pub fn of_path(path: &Path) -> Option<Self> {
        Self::from_statx(&statx(CWD, path, AtFlags::empty(), Self::FIELDS).ok()?)
    }

    /// The image behind a `/proc/<pid>/exe` link, from what the kernel holds: whoever mounted the file system it is on
    /// could let any other read wait for ever.
    pub fn of_running(exe: &Path) -> Option<Self> {
        Self::from_statx(&statx(CWD, exe, AtFlags::STATX_DONT_SYNC, Self::FIELDS).ok()?)
    }

    pub fn of_fd(fd: BorrowedFd<'_>) -> Option<Self> {
        Self::from_statx(&statx(fd, "", AtFlags::EMPTY_PATH, Self::FIELDS).ok()?)
    }

    fn from_statx(st: &Statx) -> Option<Self> {
        StatxFlags::from_bits_retain(st.stx_mask)
            .contains(Self::FIELDS)
            .then(|| Self {
                device: (st.stx_dev_major, st.stx_dev_minor),
                inode: st.stx_ino,
                uid: st.stx_uid,
                mode: u32::from(st.stx_mode),
                links: st.stx_nlink,
            })
    }

    pub fn same_file(&self, other: &Self) -> bool {
        (self.device, self.inode) == (other.device, other.inode)
    }

    /// No name is left for the file. The mark in a link's text is no proof of it: a mount can show any file under
    /// a name that ends in the mark.
    pub fn is_unlinked(&self) -> bool {
        self.links == 0
    }

    pub fn same_device(&self, other: &Self) -> bool {
        self.device == other.device
    }
}

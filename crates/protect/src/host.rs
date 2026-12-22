//! Where the agent looks and whom it trusts. Tests point it at a tree of their own.

use std::{
    os::fd::{BorrowedFd, OwnedFd},
    path::PathBuf,
};

use rustix::{
    fs::{Mode, OFlags, open},
    io::Errno,
};

use crate::{
    defaults::{EXE_DIRS, IMAGE_DIRS},
    trust::Trust,
};

/// Reads the inode generation of an open file; `NOTTY` where there is none to read.
pub(crate) type Generation = Box<dyn Fn(BorrowedFd<'_>) -> rustix::io::Result<u32> + Send + Sync>;

pub(crate) struct Host {
    pub proc_root: PathBuf,
    pub trust: Trust,
    /// A protected name counts for binaries below these; each ends in `/`.
    pub exe_dirs: Vec<String>,
    /// Where the kernel's image set looks for a protected name; each ends in `/`.
    pub image_dirs: Vec<String>,
    /// Off makes the system directories resolve one part at a time, as where openat2 is missing or refused.
    pub openat2: bool,
    pub generation: Generation,
}

impl Host {
    pub fn linux() -> Self {
        let owned = |dirs: &[&str]| dirs.iter().map(|dir| (*dir).to_owned()).collect();
        Self {
            proc_root: PathBuf::from("/proc"),
            trust: Trust::root(),
            exe_dirs: owned(&EXE_DIRS),
            image_dirs: owned(&IMAGE_DIRS),
            openat2: true,
            // shortcut: no generation is read, so only files of read-only filesystems enter the kernel's image set;
            // use FS_IOC_GETVERSION once the crate that holds the unsafe code offers it.
            generation: Box::new(|_| Err(Errno::NOTTY)),
        }
    }

    pub fn pid_dir(&self, pid: u32) -> PathBuf {
        self.proc_root.join(pid.to_string())
    }

    /// The root directory as init sees it, also from inside a container that shares the process ids of the host.
    pub fn init_root(&self) -> PathBuf {
        self.proc_root.join("1/root")
    }

    pub fn open_init_root(&self) -> rustix::io::Result<OwnedFd> {
        open(
            self.init_root(),
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
    }
}

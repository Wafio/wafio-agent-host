//! Watches the directories of the trusted files, so a replaced binary is known before the next scan: a package
//! upgrade renames a new file into place and a restart may follow within milliseconds.

use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{OsStr, OsString},
    io,
    mem::MaybeUninit,
    os::{
        fd::{AsFd, AsRawFd, OwnedFd, RawFd},
        unix::ffi::OsStrExt,
    },
    path::Path,
};

use rustix::{
    fs::inotify::{self, CreateFlags, ReadFlags, WatchFlags},
    io::Errno,
};

use crate::{
    host::Host, images::trusted_paths, leads::Leads, roster::Roster, trust::FileInfo,
    trusted_path::trusted_dir,
};

const CHANGES: WatchFlags = WatchFlags::CREATE
    .union(WatchFlags::MOVED_TO)
    .union(WatchFlags::CLOSE_WRITE)
    .union(WatchFlags::ATTRIB)
    .union(WatchFlags::DELETE)
    .union(WatchFlags::MOVED_FROM)
    .union(WatchFlags::DELETE_SELF)
    .union(WatchFlags::MOVE_SELF)
    .union(WatchFlags::ONLYDIR);

/// The directory itself went away or moved, and a new one with a new binary may take its place.
const GONE: ReadFlags = ReadFlags::IGNORED
    .union(ReadFlags::DELETE_SELF)
    .union(ReadFlags::MOVE_SELF);

/// The watch behind a directory name, and the directory it was set on: a name that is a link, or whose directory
/// was replaced, can lead to another one later.
struct Armed {
    watch: i32,
    dir: FileInfo,
}

pub(crate) struct Watch {
    inotify: OwnedFd,
    /// Init's root, the view the images are read in.
    root: OwnedFd,
    dirs: BTreeSet<OsString>,
    /// Basenames whose change matters.
    names: BTreeSet<OsString>,
    armed: BTreeMap<OsString, Armed>,
}

impl Watch {
    pub fn open(host: &Host, roster: &Roster, leads: &Leads) -> io::Result<Self> {
        let context = |what: &str, error: Errno| {
            io::Error::other(format!("{what}: {}", io::Error::from(error)))
        };
        let root = host
            .open_init_root()
            .map_err(|error| context("open the root of pid 1", error))?;
        let inotify = inotify::init(CreateFlags::CLOEXEC | CreateFlags::NONBLOCK)
            .map_err(|error| context("inotify_init1", error))?;
        let paths = trusted_paths(host, roster);
        let paths = paths.keys().map(Path::new);
        let dirs = paths
            .clone()
            .filter_map(Path::parent)
            .map(Into::into)
            .collect();
        let names = paths.filter_map(Path::file_name).map(Into::into).collect();
        let mut watch = Self {
            inotify,
            root,
            dirs,
            names,
            armed: BTreeMap::new(),
        };
        watch.rearm(host, leads);
        Ok(watch)
    }

    /// Watches what is not watched: a directory that did not exist, was moved or removed, or whose name leads
    /// elsewhere now, and the directory a configured path leads to. A directory counts when a trusted image can be
    /// read from it. Returns how many it armed. Call it before each refresh, so that a file that appeared earlier
    /// is seen by the refresh itself.
    pub fn rearm(&mut self, host: &Host, leads: &Leads) -> usize {
        let mut dirs = self.dirs.clone();
        for lead in leads.walked.values().filter_map(|walk| walk.lead.as_ref()) {
            let lead = Path::new(lead);
            if let (Some(dir), Some(name)) = (lead.parent(), lead.file_name()) {
                dirs.insert(dir.into());
                self.names.insert(name.into());
            }
        }
        dirs.iter().filter(|dir| self.arm(host, dir)).count()
    }

    fn arm(&mut self, host: &Host, path: &OsStr) -> bool {
        let root = self.root.as_fd();
        let Some(dir) = trusted_dir(host, root, Path::new(path), false)
            .or_else(|| trusted_dir(host, root, Path::new(path), true))
        else {
            return false;
        };
        let Some(info) = FileInfo::of_fd(dir.as_fd()) else {
            return false;
        };
        if let Some(armed) = self.armed.get(path) {
            if armed.dir.same_file(&info) {
                return false;
            }
            let watch = armed.watch;
            self.armed.remove(path);
            // Two names can lead to one directory, which has one watch.
            if !self.armed.values().any(|other| other.watch == watch) {
                // The kernel may have removed it already.
                _ = inotify::remove_watch(&self.inotify, watch);
            }
        }
        let held = format!("/proc/self/fd/{}", dir.as_raw_fd());
        let Ok(watch) = inotify::add_watch(&self.inotify, held, CHANGES) else {
            return false;
        };
        self.armed
            .insert(path.to_owned(), Armed { watch, dir: info });
        true
    }

    /// Reads pending events until one buffer with a change that matters, or until none is left. `true` when a file
    /// that could be a trusted image changed; `false` means the queue is empty.
    pub fn drain(&mut self) -> io::Result<bool> {
        let mut buffer = [MaybeUninit::<u8>::uninit(); 4096];
        let mut events = inotify::Reader::new(self.inotify.as_fd(), &mut buffer);
        let mut changed = false;
        loop {
            let event = match events.next() {
                Ok(event) => event,
                Err(Errno::AGAIN) => return Ok(changed),
                Err(Errno::INTR) => continue,
                Err(error) => return Err(error.into()),
            };
            let flags = event.events();
            let name = event
                .file_name()
                .map(|name| OsStr::from_bytes(name.to_bytes()));
            changed |= flags.intersects(GONE | ReadFlags::QUEUE_OVERFLOW)
                || name.is_some_and(|name| self.names.contains(name));
            if flags.intersects(GONE) {
                let watch = event.wd();
                self.armed.retain(|_, armed| armed.watch != watch);
                // A moved directory keeps its watch until it is removed here.
                if flags.contains(ReadFlags::MOVE_SELF) {
                    _ = inotify::remove_watch(&self.inotify, watch);
                }
            }
            if changed && events.is_buffer_empty() {
                return Ok(true);
            }
        }
    }

    #[cfg(test)]
    pub fn armed_dirs(&self) -> Vec<&OsStr> {
        self.armed.keys().map(OsString::as_os_str).collect()
    }
}

impl AsRawFd for Watch {
    fn as_raw_fd(&self) -> RawFd {
        self.inotify.as_raw_fd()
    }
}

#[cfg(test)]
mod tests;

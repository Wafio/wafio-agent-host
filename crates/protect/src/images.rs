//! The device, inode and generation of the trusted files, so the kernel keeps the protection of a process across
//! its exec.
//!
//! A file that cannot be identified or trusted is left out, and an exec of it drops the entry. Without init's root
//! or mount table (no CAP_SYS_PTRACE) only the images of the verified processes remain.

use std::{
    collections::{BTreeMap, HashMap},
    ffi::{OsStr, OsString},
    fs::{read_dir, read_link},
    os::{
        fd::{AsFd, BorrowedFd},
        unix::ffi::OsStrExt,
    },
    path::{Path, PathBuf},
    rc::Rc,
};

use wafio_host_bpf::abi::{ProtectedImage, ProtectedImageKey};

use crate::{
    exe_link::without_mark,
    host::Host,
    image,
    mounts::{self, Mounts},
    procfs,
    roster::Roster,
    scan::Verified,
    trust::FileInfo,
    trusted_path::{open_file, open_trusted, trusted_dir},
};

#[derive(Default)]
pub(crate) struct Images(BTreeMap<ProtectedImageKey, ProtectedImage>);

impl Images {
    /// A file that several sources list keeps what any of them says.
    fn add(&mut self, key: ProtectedImageKey, value: ProtectedImage) {
        let known = self.0.entry(key).or_default();
        *known = image::merge(*known, value);
    }
}

/// The files the kernel may trust at exec by their path: every protected name in every searched directory, and
/// every configured path. A path bound to a unit counts inside the unit only, however it is listed.
pub(crate) fn trusted_paths(host: &Host, roster: &Roster) -> BTreeMap<OsString, ProtectedImage> {
    let mut paths = BTreeMap::new();
    for name in &roster.names {
        for dir in &host.image_dirs {
            let path = OsString::from(Path::new(dir).join(name));
            if !roster.units.contains_key(&path) {
                paths.insert(path, image::of_name(&name.to_string_lossy()));
            }
        }
    }
    for path in &roster.exes {
        let value = match roster.units.get(path) {
            Some(unit) => image::of_unit(unit),
            None => Some(image::of_path()),
        };
        match value {
            Some(value) => paths.insert(path.clone(), value),
            None => paths.remove(path),
        };
    }
    paths
}

/// The content of the kernel's image set, from three sources.
pub(crate) fn kernel_images(
    host: &Host,
    roster: &Roster,
    verified: &[Verified],
) -> BTreeMap<ProtectedImageKey, ProtectedImage> {
    let mut images = Images::default();
    let mut tables = MountTables::new(host);
    add_process_images(host, verified, &mut tables, &mut images);
    if let (Ok(root), Some(mounts)) = (host.open_init_root(), tables.init.clone()) {
        let paths = trusted_paths(host, roster);
        for (path, value) in &paths {
            let follow = !image::from_name_search(value);
            if let Some(file) = open_trusted(host, root.as_fd(), Path::new(path), follow)
                && let Some(key) = image::key_of_file(host, file.as_fd(), &mounts)
            {
                images.add(key, *value);
            }
        }
        add_held_images(host, root.as_fd(), &mounts, &paths, &mut images);
    }
    images.0.retain(|_, value| value.flags != 0);
    images.0
}

/// A mount table is the same for every process of a mount namespace, so each is read once per call.
struct MountTables {
    init: Option<Rc<Mounts>>,
    by_namespace: HashMap<PathBuf, Rc<Mounts>>,
}

impl MountTables {
    fn new(host: &Host) -> Self {
        let init_dir = host.pid_dir(1);
        let init = mounts::read(&init_dir.join("mountinfo")).map(Rc::new);
        let mut by_namespace = HashMap::new();
        if let (Some(init), Ok(namespace)) = (&init, read_link(init_dir.join("ns/mnt"))) {
            by_namespace.insert(namespace, Rc::clone(init));
        }
        Self { init, by_namespace }
    }

    fn of(&mut self, dir: &Path) -> Option<Rc<Mounts>> {
        let read = || mounts::read(&dir.join("mountinfo")).map(Rc::new);
        let Ok(namespace) = read_link(dir.join("ns/mnt")) else {
            return read();
        };
        if let Some(known) = self.by_namespace.get(&namespace) {
            return Some(Rc::clone(known));
        }
        let table = read()?;
        self.by_namespace.insert(namespace, Rc::clone(&table));
        Some(table)
    }
}

/// The images of the processes the last scan verified, which may live in a mount namespace of their own or run a
/// binary that was replaced on disk. A process counts only while its start time is that of the scan, before and
/// after its image is read, and the image is the verified file: the list may be seconds old, and an id that was
/// reused or an exec would name another file.
fn add_process_images(
    host: &Host,
    verified: &[Verified],
    tables: &mut MountTables,
    images: &mut Images,
) {
    for process in verified {
        let Some(value) = process.image() else {
            continue;
        };
        let dir = host.pid_dir(process.tgid);
        let unchanged = || procfs::start_ticks(&dir) == Some(process.start_ticks);
        if !unchanged() {
            continue;
        }
        let Some(file) = open_file(&dir.join("exe")) else {
            continue;
        };
        let key = tables
            .of(&dir)
            .and_then(|mounts| image::key_of_file(host, file.as_fd(), &mounts));
        let read = FileInfo::of_fd(file.as_fd());
        let same = read
            .zip(process.file)
            .is_some_and(|(read, file)| read.same_file(&file));
        if let Some(key) = key
            && same
            && unchanged()
        {
            images.add(key, value);
        }
    }
}

/// The files init holds open at a trusted path: systemd 255 keeps `systemd-executor` open and runs it from the
/// descriptor, also after a package upgrade replaced it.
fn add_held_images(
    host: &Host,
    root: BorrowedFd<'_>,
    mounts: &Mounts,
    paths: &BTreeMap<OsString, ProtectedImage>,
    images: &mut Images,
) {
    let Ok(descriptors) = read_dir(host.pid_dir(1).join("fd")) else {
        return;
    };
    for descriptor in descriptors.flatten() {
        let link = descriptor.path();
        let Ok(target) = read_link(&link) else {
            continue;
        };
        let path = OsStr::from_bytes(without_mark(target.as_os_str().as_bytes()));
        let Some(value) = paths.get(path) else {
            continue;
        };
        // The directory the file was opened in must still be root's.
        let follow = !image::from_name_search(value);
        let trusted = Path::new(path)
            .parent()
            .and_then(|dir| trusted_dir(host, root, dir, follow));
        if trusted.is_some()
            && let Some(file) = open_file(&link)
            && let Some(key) = image::key_of_file(host, file.as_fd(), mounts)
        {
            images.add(key, *value);
        }
    }
}

#[cfg(test)]
mod tests;

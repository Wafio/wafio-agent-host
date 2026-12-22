//! A tree of files and fake processes owned by the test user, which stands in for root.

use std::{
    ffi::OsString,
    fs::{self, Permissions},
    os::{
        fd::AsRawFd,
        unix::fs::{PermissionsExt, symlink},
    },
    path::{Path, PathBuf},
};

use tempfile::TempDir;

use crate::{ProtectSettings, host::Host, trust::Trust};

pub(crate) const MOUNT_NS: &str = "mnt:[4026531840]";
pub(crate) const OTHER_MOUNT_NS: &str = "mnt:[4026532999]";
pub(crate) const CGROUP_NS: &str = "cgroup:[4026531835]";
/// What the test hosts read as the generation of every inode.
pub(crate) const GENERATION: u32 = 7;

/// `<base>/sys` is the system directory, `<base>/proc` the process tree with init in it.
pub(crate) struct Tree {
    _dir: TempDir,
    pub base: PathBuf,
}

pub(crate) fn settings(
    names: &[&str],
    exe_paths: &[&str],
    replace_defaults: bool,
) -> ProtectSettings {
    ProtectSettings {
        names: names.iter().map(|&name| name.to_owned()).collect(),
        exe_paths: exe_paths.iter().map(PathBuf::from).collect(),
        replace_defaults,
    }
}

pub(crate) fn uid() -> u32 {
    rustix::process::getuid().as_raw()
}

/// The start time a fake process gets.
pub(crate) fn start_of(pid: u32) -> u64 {
    u64::from(pid) * 10
}

pub(crate) fn mode(path: &Path, mode: u32) {
    fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
}

/// A file that has no name left, held open, and the path that still leads to it.
pub(crate) fn unlinked(file: &Path) -> (fs::File, PathBuf) {
    let held = fs::File::open(file).unwrap();
    fs::remove_file(file).unwrap();
    let path = PathBuf::from(format!("/proc/self/fd/{}", held.as_raw_fd()));
    (held, path)
}

/// Makes `link`, replacing what is there.
pub(crate) fn relink(target: impl AsRef<Path>, link: &Path) {
    _ = fs::remove_file(link);
    symlink(target, link).unwrap();
}

impl Tree {
    pub fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        mode(&base, 0o755);
        let tree = Self { _dir: dir, base };
        tree.dir("sys", 0o755);
        tree.dir("proc/1/ns", 0o755);
        tree.dir("proc/self/ns", 0o755);
        tree.link("/", "proc/1/root");
        tree.link(MOUNT_NS, "proc/1/ns/mnt");
        tree.link(CGROUP_NS, "proc/1/ns/cgroup");
        tree.link(CGROUP_NS, "proc/self/ns/cgroup");
        let mounts = fs::read_to_string("/proc/self/mountinfo").unwrap();
        tree.write("proc/1/mountinfo", &mounts);
        tree
    }

    /// A tree whose init is the test process itself, for what needs the real /proc.
    pub fn over_proc() -> Self {
        let tree = Self::new();
        fs::remove_dir_all(tree.path("proc/1")).unwrap();
        tree.link("/proc/self", "proc/1");
        tree
    }

    pub fn path(&self, relative: &str) -> PathBuf {
        self.base.join(relative)
    }

    pub fn text(&self, relative: &str) -> String {
        self.path(relative).to_str().unwrap().to_owned()
    }

    pub fn os(&self, relative: &str) -> OsString {
        self.path(relative).into()
    }

    /// Creates what is missing with mode 755, whatever the umask, and gives the last directory `bits`.
    pub fn dir(&self, relative: &str, bits: u32) -> PathBuf {
        let mut path = self.base.clone();
        for part in Path::new(relative) {
            path.push(part);
            if fs::symlink_metadata(&path).is_err() {
                fs::create_dir(&path).unwrap();
                mode(&path, 0o755);
            }
        }
        mode(&path, bits);
        path
    }

    fn parent(&self, relative: &str) {
        let parent = Path::new(relative).parent().unwrap().to_str().unwrap();
        if !parent.is_empty() && !self.path(parent).exists() {
            self.dir(parent, 0o755);
        }
    }

    pub fn file(&self, relative: &str, bits: u32) -> PathBuf {
        self.parent(relative);
        let path = self.path(relative);
        fs::write(&path, relative).unwrap();
        mode(&path, bits);
        path
    }

    pub fn write(&self, relative: &str, content: &str) {
        self.parent(relative);
        fs::write(self.path(relative), content).unwrap();
        mode(&self.path(relative), 0o644);
    }

    pub fn link(&self, target: impl AsRef<Path>, relative: &str) {
        self.parent(relative);
        relink(target, &self.path(relative));
    }

    /// Trusts the test user in place of root, and protects names below `<base>/sys`.
    pub fn host(&self) -> Host {
        let sys = format!("{}/", self.text("sys"));
        Host {
            proc_root: self.path("proc"),
            trust: Trust {
                uid: uid(),
                assumed: self.base.ancestors().skip(1).map(Path::to_owned).collect(),
            },
            exe_dirs: vec![sys.clone()],
            image_dirs: vec![sys],
            openat2: true,
            generation: Box::new(|_| Ok(GENERATION)),
        }
    }

    /// A root process of the host's mount namespace that runs `exe`.
    pub fn process(&self, pid: u32, exe: &Path) {
        let dir = format!("proc/{pid}");
        self.dir(&format!("{dir}/ns"), 0o755);
        self.link(exe, &format!("{dir}/exe"));
        let name = exe.file_name().unwrap().to_str().unwrap();
        let comm = &name[..name.len().min(15)];
        self.write(&format!("{dir}/comm"), &format!("{comm}\n"));
        self.status(pid, 0, 2);
        self.write(&format!("{dir}/environ"), "");
        self.link(MOUNT_NS, &format!("{dir}/ns/mnt"));
        self.stat(pid, start_of(pid), 0);
    }

    pub fn status(&self, pid: u32, uid: u32, parent: u32) {
        let content = format!("Name:\tx\nPPid:\t{parent}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n");
        self.write(&format!("proc/{pid}/status"), &content);
    }

    pub fn stat(&self, pid: u32, start: u64, flags: u64) {
        self.write(&format!("proc/{pid}/stat"), &stat_line("x", start, flags));
    }
}

/// A `stat` line with `flags` in field 9 and `start` in field 22.
pub(crate) fn stat_line(comm: &str, start: u64, flags: u64) -> String {
    format!("4321 ({comm}) S 1 1 1 0 -1 {flags} 0 0 0 0 0 0 0 0 20 0 1 0 {start} 1000 200\n")
}

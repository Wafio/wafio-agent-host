//! What a cgroup path says about containers. Every process in the cgroup a runtime made for a container, or below it,
//! belongs to that container: systemd inside it, Docker in Docker and a privileged container make sub-cgroups.

use std::{
    collections::HashMap,
    ffi::OsStr,
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
};

/// A component names a container's cgroup only when it holds the whole id: a short one could match another name.
const MIN_ROOT_ID_LEN: usize = 32;

/// The cgroups of one container that events can be matched on.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Identity {
    /// The cgroup the runtime made for the container.
    pub(crate) root: Option<PathBuf>,
    /// The id of the cgroup its init process sits in.
    pub(crate) init: Option<u64>,
}

/// The path on the unified hierarchy in `/proc/<pid>/cgroup`, unless that cgroup is removed. v1 hierarchies are not
/// read: their ids never equal the ones in events.
pub(crate) fn v2_path(proc_cgroup: &[u8]) -> Option<&Path> {
    let path = proc_cgroup
        .split(|&byte| byte == b'\n')
        .find_map(|line| line.strip_prefix(b"0::"))?;
    (path.starts_with(b"/") && !path.ends_with(b" (deleted)"))
        .then(|| Path::new(OsStr::from_bytes(path)))
}

/// Absolute, not the hierarchy root, and without empty, `.` or `..` components.
pub(crate) fn is_clean(path: &Path) -> bool {
    let Some(rest) = path.as_os_str().as_bytes().strip_prefix(b"/") else {
        return false;
    };
    !rest
        .split(|&byte| byte == b'/')
        .any(|part| matches!(part, b"" | b"." | b".."))
}

/// The shallowest cgroup at or above the init process's that is named after the container.
fn container_root<'a>(init: &'a Path, id: &str) -> Option<&'a Path> {
    if id.len() < MIN_ROOT_ID_LEN || !is_clean(init) {
        return None;
    }
    let named_after_it = |dir: &&Path| {
        dir.file_name().is_some_and(|name| {
            let mut windows = name.as_bytes().windows(id.len());
            windows.any(|window| window == id.as_bytes())
        })
    };
    init.ancestors().filter(named_after_it).last()
}

/// Nothing is mapped unless the path names the container: a privileged container that moved its init into
/// `sshd.service` would otherwise claim that service's processes. `init_id` 0 is unknown.
pub(crate) fn identity(init_path: &Path, id: &str, init_id: u64) -> Identity {
    let root = container_root(init_path, id).map(Path::to_path_buf);
    let init = (root.is_some() && init_id != 0).then_some(init_id);
    Identity { root, init }
}

/// The value of the deepest root at or above `path`, by whole components.
pub(crate) fn owner<'a, V>(path: &Path, roots: &'a HashMap<PathBuf, V>) -> Option<&'a V> {
    path.ancestors().find_map(|dir| roots.get(dir))
}

#[cfg(test)]
mod tests;

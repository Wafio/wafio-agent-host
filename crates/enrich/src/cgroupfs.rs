//! Reads the cgroup2 file system. The id of a cgroup in an event is the inode of its directory.

use std::{
    collections::{HashMap, VecDeque},
    fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

use crate::cgroup;

/// The directories walked below one container, so that a container cannot make a walk endless.
pub(crate) const WALK_BUDGET: usize = 4096;

/// The mount of the hierarchy event ids refer to: `base`, or `base/unified` on a hybrid host.
pub(crate) fn mount(base: &Path) -> PathBuf {
    let unified = base.join("unified");
    let has_controllers = |dir: &Path| dir.join("cgroup.controllers").exists();
    if !has_controllers(base) && has_controllers(&unified) {
        unified
    } else {
        base.to_path_buf()
    }
}

fn on_disk(mount: &Path, cgroup: &Path) -> PathBuf {
    mount.join(cgroup.strip_prefix("/").unwrap_or(cgroup))
}

/// The cgroup of a process and its id (0 when the directory cannot be read), from one read, so that both name the
/// same cgroup.
pub(crate) fn of_process(proc: &Path, mount: &Path, pid: u32) -> Option<(PathBuf, u64)> {
    let content = fs::read(proc.join(pid.to_string()).join("cgroup")).ok()?;
    let path = cgroup::v2_path(&content)?;
    let id = fs::metadata(on_disk(mount, path)).map_or(0, |metadata| metadata.ino());
    Some((path.to_path_buf(), id))
}

/// The directories at and below `from` by id, shallow ones first, and whether `budget` cut the walk. Symlinks and
/// files are skipped, and the hierarchy root is never walked.
fn walk(mount: &Path, from: &Path, budget: usize) -> (Vec<(u64, PathBuf)>, bool) {
    let mut found = Vec::new();
    let mut cut = false;
    let mut queue = VecDeque::new();
    if cgroup::is_clean(from) {
        queue.push_back(from.to_path_buf());
    }
    while let Some(dir) = queue.pop_front() {
        let path = on_disk(mount, &dir);
        let Ok(metadata) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !metadata.is_dir() {
            continue;
        }
        found.push((metadata.ino(), dir.clone()));
        for entry in fs::read_dir(&path).into_iter().flatten().flatten() {
            if !entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                continue;
            }
            if found.len() + queue.len() < budget {
                queue.push_back(dir.join(entry.file_name()));
            } else {
                cut = true;
            }
        }
    }
    (found, cut)
}

/// Every cgroup at and below the roots, with the value of the deepest root above it, and whether the budget cut a walk.
pub(crate) fn owners<V: Clone>(
    mount: &Path,
    roots: &HashMap<PathBuf, V>,
) -> (HashMap<u64, V>, bool) {
    let mut owners = HashMap::new();
    let mut cut = false;
    for root in roots.keys() {
        let (found, truncated) = walk(mount, root, WALK_BUDGET);
        cut |= truncated;
        let owned = found
            .into_iter()
            .filter_map(|(id, dir)| Some((id, cgroup::owner(&dir, roots)?.clone())));
        owners.extend(owned);
    }
    (owners, cut)
}

/// The cgroups at and below the root `from` that are its own, not those of a root nested in it, and whether the budget
/// cut the walk.
pub(crate) fn owned_below<V: PartialEq>(
    mount: &Path,
    from: &Path,
    roots: &HashMap<PathBuf, V>,
) -> (Vec<u64>, bool) {
    let (found, cut) = walk(mount, from, WALK_BUDGET);
    let own = found
        .into_iter()
        .filter(|(_, dir)| cgroup::owner(dir, roots) == roots.get(from))
        .map(|(id, _)| id)
        .collect();
    (own, cut)
}

#[cfg(test)]
mod tests;

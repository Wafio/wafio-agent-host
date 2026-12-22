//! Which systemd unit a process runs in.

use std::{io::ErrorKind, path::Path};

use crate::identity::Check;
use crate::procfs::{head, same_namespace};

/// Where init has the hierarchy of its units mounted: the unified one, or the systemd one of a v1 or hybrid host.
const HIERARCHIES: [&str; 3] = [
    "sys/fs/cgroup",
    "sys/fs/cgroup/unified",
    "sys/fs/cgroup/systemd",
];

const MEMBERS_LIMIT: u64 = 1 << 20;

/// `/proc/<pid>/cgroup` is shown relative to the reader's cgroup namespace. A link that cannot be read counts as
/// shared: init's links are gated like its exe link, which the self-check reports.
fn shares_init_namespace(proc_root: &Path) -> bool {
    same_namespace(
        &proc_root.join("self/ns/cgroup"),
        &proc_root.join("1/ns/cgroup"),
    ) != Check::No
}

/// The cgroup of the process as init sees it. From a private namespace only `/system.slice/<unit>` can be told,
/// by the member list of the unit under init's root; `None` for anything else.
pub(crate) fn of_process(proc_root: &Path, pid: u32, unit: &str) -> Option<String> {
    if shares_init_namespace(proc_root) {
        return from_file(&proc_root.join(pid.to_string()).join("cgroup"));
    }
    let slice = format!("/system.slice/{unit}");
    for hierarchy in HIERARCHIES {
        let members = proc_root
            .join("1/root")
            .join(hierarchy)
            .join(&slice[1..])
            .join("cgroup.procs");
        match head(&members, MEMBERS_LIMIT) {
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Ok(members) => {
                let pid = pid.to_string();
                return members
                    .split(u8::is_ascii_whitespace)
                    .any(|member| member == pid.as_bytes())
                    .then_some(slice);
            }
            Err(_) => return None,
        }
    }
    None
}

/// The unified `0::<path>` line, or the v1 `name=systemd` line.
fn from_file(path: &Path) -> Option<String> {
    let text = head(path, 64 * 1024).ok()?;
    let text = String::from_utf8_lossy(&text);
    let mut systemd = None;
    for line in text.split('\n') {
        if let Some(unified) = line.strip_prefix("0::") {
            return Some(unified.to_owned());
        }
        // `<id>:<controllers>:<path>`, where the path may hold colons.
        let mut fields = line.splitn(3, ':').skip(1);
        if let (Some(controllers), Some(path)) = (fields.next(), fields.next())
            && controllers.split(',').any(|name| name == "name=systemd")
        {
            systemd = Some(path.to_owned());
        }
    }
    systemd
}

/// Whether the unit of a process can be told on this host at all.
pub(crate) fn unit_check_available(proc_root: &Path) -> bool {
    shares_init_namespace(proc_root)
        || HIERARCHIES.iter().any(|hierarchy| {
            proc_root
                .join("1/root")
                .join(hierarchy)
                .join("system.slice")
                .exists()
        })
}

#[cfg(test)]
mod tests;

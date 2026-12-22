//! The memory the maps are sized from: `MemTotal`, lowered by the cgroup limit on the agent's own path, since kernels
//! from 5.11 charge map memory to the cgroup.

use std::{fmt, fs, path::Path};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemorySource {
    Meminfo,
    Cgroup,
    Unknown,
}

/// The word of the log line and of the status.
impl fmt::Display for MemorySource {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Meminfo => "meminfo",
            Self::Cgroup => "cgroup",
            Self::Unknown => "unknown",
        })
    }
}

/// The memory the maps are sized from: the host's, or the cgroup limit when that is lower.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostMemory {
    pub bytes: u64,
    pub source: MemorySource,
}

impl HostMemory {
    /// `root` is `/` outside tests.
    pub fn read(root: &Path) -> Self {
        let meminfo = fs::read_to_string(root.join("proc/meminfo"));
        let Some(total) = meminfo.ok().and_then(|text| mem_total(&text)) else {
            return Self {
                bytes: 0,
                source: MemorySource::Unknown,
            };
        };
        match cgroup_limit(root) {
            Some(limit) if limit < total => Self {
                bytes: limit,
                source: MemorySource::Cgroup,
            },
            _ => Self {
                bytes: total,
                source: MemorySource::Meminfo,
            },
        }
    }
}

/// The `MemTotal:` line of /proc/meminfo, in bytes.
fn mem_total(meminfo: &str) -> Option<u64> {
    let rest = meminfo
        .lines()
        .find_map(|line| line.strip_prefix("MemTotal:"))?;
    let mut fields = rest.split_whitespace();
    match (fields.next(), fields.next(), fields.next()) {
        (Some(kib), Some("kB"), None) => {
            let kib: u64 = kib.parse().ok().filter(|kib| *kib > 0)?;
            kib.checked_mul(1024)
        }
        _ => None,
    }
}

/// The smallest `memory.max` from the agent's cgroup up to the root. A limit of 0 is no memory size.
fn cgroup_limit(root: &Path) -> Option<u64> {
    let own = fs::read_to_string(root.join("proc/self/cgroup")).ok()?;
    // shortcut: cgroup v1 is ignored; read the v1 memory controller when a v1-only host matters.
    let path = own
        .lines()
        .find_map(|line| line.strip_prefix("0::"))?
        .trim();
    let path = path.strip_suffix(" (deleted)").unwrap_or(path);
    if path.is_empty() {
        return None;
    }
    let mut parts = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            part => parts.push(part),
        }
    }
    let top = root.join("sys/fs/cgroup");
    (0..=parts.len())
        .filter_map(|depth| {
            let mut dir = top.clone();
            dir.extend(&parts[..depth]);
            let limit = fs::read_to_string(dir.join("memory.max")).ok()?;
            limit.trim().parse().ok().filter(|limit| *limit > 0)
        })
        .min()
}

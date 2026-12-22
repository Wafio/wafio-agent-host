//! The files of one process directory, each read with a bound.

use std::{
    ffi::OsString,
    fs::{File, read_link},
    io::{self, Read},
    path::Path,
};

use crate::identity::Check;

/// More than any `stat`, `comm`, `cgroup` or the start of a `status` holds.
const SMALL: u64 = 64 * 1024;
/// execve takes 6 MiB of arguments and environment at most.
const ENVIRON: u64 = 8 << 20;
/// Thousands of container mounts fit.
pub(crate) const MOUNTINFO: u64 = 16 << 20;

/// PF_KTHREAD among the task flags, field 9 of `stat`.
const KERNEL_THREAD: u64 = 0x0020_0000;
const START_TIME_FIELD: usize = 22;

/// Variables that make the dynamic loader run code the binary did not ship with.
const LOADER_VARIABLES: [&[u8]; 3] = [b"LD_PRELOAD=", b"LD_AUDIT=", b"LD_LIBRARY_PATH="];

/// The first `limit` bytes of the file.
pub(crate) fn head(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let mut data = Vec::new();
    File::open(path)?.take(limit).read_to_end(&mut data)?;
    Ok(data)
}

/// Empty when unreadable.
pub(crate) fn comm(dir: &Path) -> Vec<u8> {
    let mut comm = head(&dir.join("comm"), SMALL).unwrap_or_default();
    while comm.last().is_some_and(|&byte| byte == b'\n' || byte == 0) {
        comm.pop();
    }
    comm
}

pub(crate) fn exe_link(dir: &Path) -> Option<OsString> {
    read_link(dir.join("exe")).ok().map(Into::into)
}

/// The numeric field `number` of a `stat` line, counted from 1. The name in field 2 may hold spaces and
/// parentheses, so fields are counted from the last `)`.
pub(crate) fn stat_field(stat: &[u8], number: usize) -> Option<u64> {
    let end = stat.iter().rposition(|&byte| byte == b')')?;
    let rest = std::str::from_utf8(&stat[end + 1..]).ok()?;
    let mut fields = rest.split_ascii_whitespace();
    fields.nth(number.checked_sub(3)?)?.parse().ok()
}

fn stat(dir: &Path, number: usize) -> Option<u64> {
    stat_field(&head(&dir.join("stat"), SMALL).ok()?, number)
}

pub(crate) fn start_ticks(dir: &Path) -> Option<u64> {
    stat(dir, START_TIME_FIELD)
}

pub(crate) fn kernel_thread(dir: &Path) -> Check {
    stat(dir, 9).map_or(Check::Unknown, |flags| (flags & KERNEL_THREAD != 0).into())
}

/// The values of one `status` line.
fn status_line(dir: &Path, key: &str) -> Option<String> {
    let status = head(&dir.join("status"), SMALL).ok()?;
    String::from_utf8_lossy(&status)
        .lines()
        .find_map(|line| line.strip_prefix(key).map(str::to_owned))
}

/// Whether the real, effective, saved and filesystem user are all root: anyone can run a genuine binary, but never
/// as root.
pub(crate) fn root_uids(dir: &Path) -> Check {
    let Some(line) = status_line(dir, "Uid:") else {
        return Check::Unknown;
    };
    let mut uids = line.split_whitespace().peekable();
    if uids.peek().is_none() {
        return Check::Unknown;
    }
    uids.all(|uid| uid == "0").into()
}

/// Whoever traces a process can make it run anything. A status that cannot be read counts as traced.
pub(crate) fn traced(dir: &Path) -> bool {
    if head(&dir.join("status"), SMALL).is_err() {
        return true;
    }
    status_line(dir, "TracerPid:").is_some_and(|tracer| tracer.trim() != "0")
}

pub(crate) fn parent_is_init(dir: &Path) -> bool {
    status_line(dir, "PPid:").is_some_and(|parent| parent.trim() == "1")
}

/// Whether the initial environment asks the loader to inject code. An unreadable one reads as no: the checks of
/// owner and file remain. One too long to check reads as yes.
pub(crate) fn loader_injection(dir: &Path) -> bool {
    let Ok(environment) = head(&dir.join("environ"), ENVIRON + 1) else {
        return false;
    };
    environment.len() as u64 > ENVIRON
        || environment.split(|&byte| byte == 0).any(|entry| {
            LOADER_VARIABLES
                .iter()
                .any(|variable| entry.len() > variable.len() && entry.starts_with(variable))
        })
}

/// Whether two `ns` links name the same namespace.
pub(crate) fn same_namespace(one: &Path, other: &Path) -> Check {
    match (read_link(one), read_link(other)) {
        (Ok(one), Ok(other)) => (one == other).into(),
        _ => Check::Unknown,
    }
}

#[cfg(test)]
mod tests;

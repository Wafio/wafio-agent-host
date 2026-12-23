//! The ports sshd listens on, from /proc.

use std::{
    collections::HashSet,
    fs::{self, File},
    io::{BufRead, BufReader},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::{Mutex, PoisonError},
    time::{Duration, Instant},
};

#[cfg(test)]
mod tests;

const CACHE_FOR: Duration = Duration::from_secs(60);
const DAEMONS: [&str; 2] = ["sshd", "dropbear"];
/// Directories only root installs into.
const SYSTEM_DIRS: [&str; 8] = [
    "/usr/sbin",
    "/usr/bin",
    "/sbin",
    "/bin",
    "/usr/lib",
    "/usr/libexec",
    "/usr/local",
    "/nix/store",
];
const TCP_LISTEN: &str = "0A";

/// Scans at most once a minute.
#[derive(Default)]
pub(crate) struct SshPorts(Mutex<Option<(Instant, Vec<u16>)>>);

impl SshPorts {
    /// Sorted; empty when no listener of an SSH daemon was found.
    pub fn get(&self) -> Vec<u16> {
        let mut cache = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        match cache.as_ref() {
            Some((at, ports)) if at.elapsed() < CACHE_FOR => ports.clone(),
            _ => {
                let ports = scan(Path::new("/proc"), 0);
                *cache = Some((Instant::now(), ports.clone()));
                ports
            }
        }
    }
}

/// The `comm` of a process is its own to choose, so the executable and the owner have to agree with it: any user can
/// run a program called sshd, and its port would then replace the SSH port the lockout guard protects.
fn is_daemon(comm: &str, executable: &Path) -> bool {
    let Some(text) = executable.to_str() else {
        return false;
    };
    let executable = PathBuf::from(text.strip_suffix(" (deleted)").unwrap_or(text));
    let name = executable.file_name().and_then(|name| name.to_str());
    let in_system_dir = SYSTEM_DIRS.iter().any(|dir| executable.starts_with(dir));
    in_system_dir
        && DAEMONS
            .iter()
            .any(|daemon| comm == *daemon && name.is_some_and(|name| name.starts_with(daemon)))
}

fn socket_inode(link: &Path) -> Option<u64> {
    let text = link.to_str()?;
    text.strip_prefix("socket:[")?
        .strip_suffix(']')?
        .parse()
        .ok()
}

/// The local ports of the listening sockets of `inodes`, from the text of /proc/net/tcp or tcp6.
fn listen_ports(table: impl BufRead, inodes: &HashSet<u64>, ports: &mut Vec<u16>) {
    // The first line names the columns: sl local rem st tx:rx tr:when retrnsmt uid timeout inode.
    for line in table.lines().skip(1).map_while(Result::ok) {
        let mut fields = line.split_whitespace();
        let local = fields.nth(1);
        let state = fields.nth(1);
        let inode = fields.nth(5).and_then(|inode| inode.parse::<u64>().ok());
        let port = local
            .and_then(|local| local.split_once(':'))
            .and_then(|(_, port)| u16::from_str_radix(port, 16).ok());
        if state == Some(TCP_LISTEN)
            && inode.is_some_and(|inode| inodes.contains(&inode))
            && let Some(port) = port.filter(|&port| port != 0)
        {
            ports.push(port);
        }
    }
}

/// The socket inodes of the SSH daemons run by `owner`.
fn daemon_sockets(proc: &Path, owner: u32) -> HashSet<u64> {
    let mut inodes = HashSet::new();
    let Ok(processes) = fs::read_dir(proc) else {
        return inodes;
    };
    for process in processes.flatten() {
        let name = process.file_name();
        if !name
            .to_str()
            .is_some_and(|name| name.parse::<u32>().is_ok())
        {
            continue;
        }
        let dir = process.path();
        if !fs::metadata(&dir).is_ok_and(|metadata| metadata.uid() == owner) {
            continue;
        }
        let comm = fs::read_to_string(dir.join("comm"));
        let executable = fs::read_link(dir.join("exe"));
        let (Ok(comm), Ok(executable)) = (comm, executable) else {
            continue;
        };
        if !is_daemon(comm.trim(), &executable) {
            continue;
        }
        let descriptors = fs::read_dir(dir.join("fd")).into_iter().flatten().flatten();
        let links = descriptors.filter_map(|fd| fs::read_link(fd.path()).ok());
        inodes.extend(links.filter_map(|link| socket_inode(&link)));
    }
    inodes
}

fn scan(proc: &Path, owner: u32) -> Vec<u16> {
    let inodes = daemon_sockets(proc, owner);
    let mut ports = Vec::new();
    if inodes.is_empty() {
        return ports;
    }
    for table in ["net/tcp", "net/tcp6"] {
        if let Ok(file) = File::open(proc.join(table)) {
            listen_ports(BufReader::new(file), &inodes, &mut ports);
        }
    }
    ports.sort_unstable();
    ports.dedup();
    ports
}

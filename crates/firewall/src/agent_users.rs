//! The users the agents run as: root and those of the WAF agent's service. The TC program lets them alone open
//! connections to the control plane when the policy says so.

use std::{fs, io, path::Path};

use rustix::io::Errno;
use wafio_host_bpf::{FirewallMaps, MapError};

use crate::port_rules;

#[cfg(test)]
mod tests;

const UNIT: &str = "wafio-waf-agent.service";
/// Counts until the service was seen running.
const DEFAULT_USER: &str = "wafio";
/// Half of the map: new users fit beside the old ones.
const MAX_USERS: usize = 8;
const CGROUP_ROOTS: [&str; 3] = [
    "sys/fs/cgroup",
    "sys/fs/cgroup/unified",
    "sys/fs/cgroup/systemd",
];

#[derive(Debug, Default)]
pub(crate) struct AgentUsers {
    /// Root left out; empty before a user was found.
    users: Vec<u32>,
    /// The service could not be read and that was logged.
    lost: bool,
}

impl AgentUsers {
    /// Reads the users and writes them with root to the map. While they cannot be read, the last ones stay.
    pub fn refresh(&mut self, maps: &mut FirewallMaps, proc_root: &Path, passwd: &Path) {
        if maps.agent_uids.is_none() {
            return;
        }
        let found = service_users(proc_root, UNIT);
        match &found {
            Ok(users) if !users.is_empty() => self.users.clone_from(users),
            _ if self.users.is_empty() => {
                self.users = user_id(passwd, DEFAULT_USER).into_iter().collect();
            }
            _ => {}
        }
        match found {
            Ok(_) => self.lost = false,
            Err(error) if !self.lost && for_agents_only(maps) => {
                self.lost = true;
                let users: Vec<String> = self.users.iter().map(ToString::to_string).collect();
                tracing::warn!(
                    "the user of {UNIT} cannot be read ({error}): root and the users [{}] still reach the control plane",
                    users.join(" ")
                );
            }
            Err(_) => {}
        }
        if let Err(error) = write(maps, &self.users) {
            tracing::warn!("WARN: users that may reach the control plane: {error}");
        }
    }
}

/// Whether the policy in force keeps other processes from the pass to the control plane.
fn for_agents_only(maps: &FirewallMaps) -> bool {
    port_rules::policy(maps).is_ok_and(|policy| policy.control_plane_egress == "agents_only")
}

/// Adds first and removes then, so a user that stays is never missing. Root is always there.
fn write(maps: &mut FirewallMaps, users: &[u32]) -> Result<(), MapError> {
    let Some(map) = maps.agent_uids.as_mut() else {
        return Ok(());
    };
    let mut wanted = vec![0];
    wanted.extend_from_slice(users);
    wanted.truncate(MAX_USERS);
    let mut stale = Vec::new();
    let mut result = map.for_each(&mut |user, _| {
        if !wanted.contains(user) {
            stale.push(*user);
        }
    });
    for user in &wanted {
        result = result.and(map.insert(user, &1));
    }
    for user in stale {
        result = result.and(map.remove(&user).map(drop));
    }
    result
}

/// The users other than root of the processes in the cgroup of a system service, where only root can put one. A service
/// that starts has only root's at first; one without a process is an error.
fn service_users(proc_root: &Path, unit: &str) -> io::Result<Vec<u32>> {
    for root in CGROUP_ROOTS {
        let cgroup = proc_root
            .join("1/root")
            .join(root)
            .join("system.slice")
            .join(unit);
        let processes = match fs::read_to_string(cgroup.join("cgroup.procs")) {
            Ok(processes) => processes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        let mut users = Vec::new();
        let mut running = false;
        for pid in processes.split_whitespace() {
            let user = match socket_user(&proc_root.join(pid).join("status")) {
                Ok(user) => user,
                Err(error) if ended(&error) => continue,
                Err(error) => return Err(error),
            };
            running = true;
            if user != 0 && !users.contains(&user) {
                users.push(user);
            }
        }
        if running {
            return Ok(users);
        }
        break;
    }
    Err(io::Error::other("the service is not running"))
}

fn ended(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::NotFound
        || error.raw_os_error() == Some(Errno::SRCH.raw_os_error())
}

/// The user that owns the sockets a process opens: its file system user, the fourth of the `Uid` line.
fn socket_user(status: &Path) -> io::Result<u32> {
    let text = fs::read_to_string(status)?;
    text.lines()
        .filter_map(|line| line.strip_prefix("Uid:"))
        .filter_map(|ids| {
            let ids: Vec<&str> = ids.split_whitespace().collect();
            let [_, _, _, user] = ids[..] else {
                return None;
            };
            user.parse().ok()
        })
        .next()
        .ok_or_else(|| io::Error::other(format!("{} has no user", status.display())))
}

/// The id `passwd` gives a user name.
fn user_id(passwd: &Path, name: &str) -> Option<u32> {
    let text = fs::read_to_string(passwd).ok()?;
    let mut fields = text
        .lines()
        .map(|line| line.split(':'))
        .find_map(|mut line| (line.next() == Some(name)).then_some(line))?;
    fields.nth(1)?.parse().ok()
}

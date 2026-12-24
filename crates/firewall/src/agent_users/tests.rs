//! Which users the TC program lets through, and that the last ones stay while the service cannot be read.

use std::{fs, path::Path};

use tempfile::TempDir;
use wafio_host_bpf::{
    abi::{CONTROL_PLANE_AGENTS_ONLY, PortPolicyConfig},
    fake::{FakeMap, firewall_maps},
};

use super::*;

mod kernel;

/// A `/proc` with a systemd unit whose processes have the given `Uid` lines; `""` is one that has ended.
fn tree(root: &Path, hierarchy: &str, unit: &str, processes: Option<&[(u32, &str)]>) {
    let cgroup = root
        .join("1/root")
        .join(hierarchy)
        .join("system.slice")
        .join(unit);
    let Some(processes) = processes else {
        let _ = fs::remove_dir_all(cgroup);
        return;
    };
    let mut pids = String::new();
    for (pid, ids) in processes {
        pids.push_str(&format!("{pid}\n"));
        let process = root.join(pid.to_string());
        let _ = fs::remove_dir_all(&process);
        if !ids.is_empty() {
            fs::create_dir_all(&process).unwrap();
            let status = format!("Name:\tx\nUid:\t{ids}\nGid:\t7\t7\t7\t7\n");
            fs::write(process.join("status"), status).unwrap();
        }
    }
    fs::create_dir_all(&cgroup).unwrap();
    fs::write(cgroup.join("cgroup.procs"), pids).unwrap();
}

#[test]
fn the_users_of_a_service_are_those_of_its_sockets() {
    type Case = (
        &'static str,
        Option<&'static [(u32, &'static str)]>,
        Result<&'static [u32], &'static str>,
    );
    let cases: [Case; 9] = [
        (
            "one user",
            Some(&[(10, "990\t990\t990\t990"), (11, "990\t990\t990\t990")]),
            Ok(&[990]),
        ),
        (
            "the user of the sockets",
            Some(&[(12, "0\t0\t0\t990"), (13, "991\t991\t991\t991")]),
            Ok(&[990, 991]),
        ),
        ("starting as root", Some(&[(14, "0\t0\t0\t0")]), Ok(&[])),
        (
            "root beside the user",
            Some(&[(14, "0\t0\t0\t0"), (19, "990\t990\t990\t990")]),
            Ok(&[990]),
        ),
        (
            "one ended",
            Some(&[(15, ""), (16, "990\t990\t990\t990")]),
            Ok(&[990]),
        ),
        ("all ended", Some(&[(17, "")]), Err("not running")),
        ("no process", Some(&[]), Err("not running")),
        ("no unit", None, Err("not running")),
        ("unreadable", Some(&[(18, "990")]), Err("has no user")),
    ];
    for (name, processes, want) in cases {
        for hierarchy in CGROUP_ROOTS {
            let root = TempDir::new().unwrap();
            tree(root.path(), hierarchy, "a.service", processes);
            let got = service_users(root.path(), "a.service");
            match want {
                Ok(users) => assert_eq!(got.unwrap(), users, "{name} in {hierarchy}"),
                Err(part) => {
                    let error = got.unwrap_err().to_string();
                    assert!(error.contains(part), "{name} in {hierarchy}: {error}");
                }
            }
        }
    }
}

#[test]
fn the_last_users_stay_while_the_service_cannot_be_read() {
    let root = TempDir::new().unwrap();
    let passwd = root.path().join("passwd");
    fs::write(
        &passwd,
        "root:x:0:0::/root:/bin/sh\nwafio:x:555:555::/:/bin/false\n",
    )
    .unwrap();
    let held = FakeMap::new(16);
    let mut maps = firewall_maps();
    maps.agent_uids = Some(held.boxed());
    let mut users = AgentUsers::default();
    let mut step = |processes: Option<&[(u32, &str)]>, maps: &mut FirewallMaps| {
        tree(root.path(), "sys/fs/cgroup", UNIT, processes);
        users.refresh(maps, root.path(), &passwd);
        let mut ids: Vec<u32> = held.entries().iter().map(|(user, _)| *user).collect();
        ids.sort_unstable();
        (ids, users.lost)
    };

    // Not seen yet: the user of the name.
    assert_eq!(step(None, &mut maps), (vec![0, 555], false));
    let running: &[(u32, &str)] = &[(10, "990\t990\t990\t990")];
    assert_eq!(step(Some(running), &mut maps), (vec![0, 990], false));
    assert_eq!(step(None, &mut maps), (vec![0, 990], false));

    let agents_only = PortPolicyConfig {
        other_protocols: 2 | CONTROL_PLANE_AGENTS_ONLY << 16,
        ..PortPolicyConfig::default()
    };
    maps.port_policy_config.insert(&0, &agents_only).unwrap();
    assert_eq!(step(None, &mut maps), (vec![0, 990], true));
    let other: &[(u32, &str)] = &[(11, "991\t991\t991\t991")];
    assert_eq!(step(Some(other), &mut maps), (vec![0, 991], false));
    let starting: &[(u32, &str)] = &[(12, "0\t0\t0\t0")];
    assert_eq!(step(Some(starting), &mut maps), (vec![0, 991], false));
    assert_eq!(step(None, &mut maps), (vec![0, 991], true));

    let ids: Vec<String> = (0..40)
        .map(|i| vec![(2000 + i).to_string(); 4].join("\t"))
        .collect();
    let many: Vec<(u32, &str)> = ids
        .iter()
        .zip(100..)
        .map(|(ids, pid)| (pid, ids.as_str()))
        .collect();
    let mut wanted = vec![0];
    wanted.extend(2000..2000 + MAX_USERS as u32 - 1);
    assert_eq!(step(Some(&many), &mut maps), (wanted, false));
}

use std::path::{Path, PathBuf};

use wafio_host_bpf::abi::{PROTECT_ANY, PROTECT_ROOT, PROTECT_UNIT};

use super::*;
use crate::testing::{OTHER_MOUNT_NS, Tree, settings, start_of};

const UNIT: &str = "wafio-waf-agent.service";
const AGENT: u32 = 300;

fn member(tree: &Tree, pid: u32, cgroup: &str) {
    tree.status(pid, 999, 2);
    tree.write(&format!("proc/{pid}/cgroup"), &format!("0::{cgroup}\n"));
}

/// Processes of every kind the scan must tell apart. `waf` is a configured path bound to a unit.
fn populate(tree: &Tree, waf: &Path, kubelet: &Path, loose: &Path) {
    let sshd = tree.file("sys/sshd", 0o755);
    let dockerd = tree.file("sys/dockerd", 0o755);
    let python = tree.file("sys/python3", 0o755);
    let copy = tree.file("tmp/sshd", 0o755);
    let waf_copy = tree.file("tmp/waf-agent", 0o755);
    let own = format!("/system.slice/{UNIT}");
    let session = "/user.slice/user-1000.slice/session-3.scope";
    let run = |pid, exe: &Path| tree.process(pid, exe);
    run(1, &sshd); // init is guarded by the kernel already
    run(100, &sshd);
    run(101, &copy);
    run(102, &sshd); // no exe: a name alone is never enough
    std::fs::remove_file(tree.path("proc/102/exe")).unwrap();
    run(103, &python);
    tree.write("proc/103/comm", "sshd\n");
    run(104, &dockerd);
    // A replaced image in a mount namespace of its own.
    let replaced = tree.file("sys/sshd (deleted)", 0o755);
    run(105, &replaced);
    tree.link(OTHER_MOUNT_NS, "proc/105/ns/mnt");
    run(107, &replaced);
    run(106, &dockerd); // no stat: no kernel entry
    std::fs::remove_file(tree.path("proc/106/stat")).unwrap();
    run(AGENT, &sshd);
    // The agent in its unit, out of it, with no cgroup, and two that only carry its name from inside the unit.
    run(108, waf);
    member(tree, 108, &own);
    run(109, waf);
    member(tree, 109, session);
    run(110, waf);
    tree.status(110, 1000, 2);
    run(112, &python);
    member(tree, 112, &own);
    run(113, &waf_copy);
    member(tree, 113, &own);
    // Genuine files that others can write.
    run(116, kubelet);
    run(117, kubelet);
    run(118, loose);
    // Not protected for another reason too: the path says nothing the operator could fix.
    run(119, loose);
    tree.status(119, 1000, 2);
    run(120, loose);
    tree.write("proc/120/environ", "LD_PRELOAD=/tmp/x.so\0");
}

#[test]
fn lists_the_verified_processes_and_what_others_can_write_under_them() {
    let tree = Tree::new();
    let kubelet = tree.file("sys/kubelet", 0o775);
    let loose = tree.file("sys/loose/sshd", 0o755);
    tree.dir("sys/loose", 0o775);
    let waf = tree.file("opt/waf-agent", 0o755);
    populate(&tree, &waf, &kubelet, &loose);
    let mut host = tree.host();
    host.exe_dirs.push(format!("{}/", tree.text("sys/loose")));
    // Without the built-in list: its unit paths would be walked on the machine that runs the test.
    let names = settings(
        &["sshd", "dockerd", "kubelet"],
        &[waf.to_str().unwrap()],
        true,
    );
    let mut roster = Roster::new(&names, &host.exe_dirs);
    roster.units.insert(waf.clone().into(), UNIT.into());

    let scan = scan(&host, &roster, &Leads::walk(&host, &roster), AGENT).unwrap();
    let found: Vec<(u32, u64, bool, Option<&str>)> = scan
        .found
        .iter()
        .map(|p| (p.tgid, p.start_ticks, p.configured, p.unit.as_deref()))
        .collect();
    assert_eq!(
        found,
        [
            (100, start_of(100), false, None),
            (104, start_of(104), false, None),
            (107, start_of(107), false, None),
            (108, start_of(108), true, Some(UNIT)),
        ]
    );
    let untrusted: Vec<PathBuf> = scan.untrusted.into_iter().map(PathBuf::from).collect();
    assert_eq!(untrusted, [kubelet, tree.path("sys/loose")]);

    let images: Vec<u64> = scan
        .found
        .iter()
        .map(|p| p.image().unwrap().flags)
        .collect();
    assert_eq!([images[1], images[3]], [PROTECT_ROOT, PROTECT_UNIT]);
}

#[test]
fn a_missing_process_tree_is_an_error() {
    let tree = Tree::new();
    let mut host = tree.host();
    host.proc_root = tree.path("missing");
    let roster = Roster::new(&settings(&[], &[], false), &host.exe_dirs);
    let error = scan(&host, &roster, &Leads::default(), 2).err().unwrap();
    assert!(error.to_string().starts_with("open "), "{error}");
}

#[test]
fn a_kernel_entry_stays_only_for_the_process_that_was_verified() {
    let tree = Tree::new();
    let nginx = tree.file("sys/nginx", 0o755);
    let sshd = tree.file("sys/sshd", 0o755);
    let daemon = tree.file("opt/agentd", 0o755);
    let roster = Roster::new(
        &settings(&["nginx", "sshd"], &[daemon.to_str().unwrap()], true),
        &tree.host().exe_dirs,
    );
    for (pid, exe) in [(10, &nginx), (11, &sshd), (12, &daemon)] {
        tree.process(pid, exe);
    }
    let host = tree.host();
    let leads = Leads::walk(&host, &roster);
    let found = scan(&host, &roster, &leads, 2).unwrap().found;
    let [nginx_found, sshd_found, daemon_found] = &found[..] else {
        panic!("{found:?}");
    };
    assert_eq!(daemon_found.image().unwrap().flags, PROTECT_ANY);
    assert!(found.iter().all(|process| still_runs(&host, process)));

    for pid in [10, 11, 12] {
        tree.status(pid, 33, 2);
    }
    // A name needs root still; OpenSSH switches the user itself, and a path needs no root.
    assert!(!still_runs(&host, nginx_found));
    assert!(still_runs(&host, sshd_found));
    assert!(still_runs(&host, daemon_found));
    tree.status(10, 33, 1);
    assert!(
        still_runs(&host, nginx_found),
        "a child of init is left to its exec"
    );

    tree.status(10, 0, 2);
    tree.link(&sshd, "proc/10/exe");
    assert!(!still_runs(&host, nginx_found), "exec");
    tree.stat(12, start_of(12) + 1, 0);
    assert!(!still_runs(&host, daemon_found), "the id was reused");
    std::fs::remove_dir_all(tree.path("proc/11")).unwrap();
    assert!(!still_runs(&host, sshd_found), "exited");
}

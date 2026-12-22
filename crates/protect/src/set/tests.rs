use std::fs;

use wafio_host_bpf::{ProtectMaps, fake::FakeMap};

use super::*;
use crate::testing::{OTHER_MOUNT_NS, Tree, mode, settings, start_of, uid};

const AGENT: u32 = 4242;

fn maps(tgids: &FakeMap<u32, u64>) -> ProtectMaps {
    ProtectMaps {
        tgids: Some(tgids.boxed()),
        images: Some(FakeMap::new(16).boxed()),
        fork_budget: Some(FakeMap::array(3).boxed()),
    }
}

fn process(pid: u32, comm: &str) -> ProcessRef<'_> {
    ProcessRef {
        pid,
        start_ns: 0,
        comm,
    }
}

fn daemons(tree: &Tree, maps: ProtectMaps) -> ProtectedSet {
    let settings = settings(&["sshd", "dockerd", "systemd"], &[], true);
    ProtectedSet::new(tree.host(), &settings, maps, AGENT)
}

#[test]
fn init_the_agent_and_verified_daemons_are_refused_and_nothing_else() {
    let tree = Tree::new();
    let sshd = tree.file("sys/sshd", 0o755);
    let curl = tree.file("sys/curl", 0o755);
    tree.process(200, &sshd);
    tree.process(201, &curl);
    // No exe and not a kernel thread: a name alone is not enough.
    tree.process(202, &sshd);
    fs::remove_file(tree.path("proc/202/exe")).unwrap();
    // A container's image at the path.
    tree.process(203, &sshd);
    tree.link(OTHER_MOUNT_NS, "proc/203/ns/mnt");
    tree.link(format!("{} (deleted)", sshd.display()), "proc/203/exe");
    // The genuine binary started by an unprivileged user, and with an injected library.
    tree.process(204, &sshd);
    tree.status(204, 1000, 2);
    tree.process(205, &sshd);
    tree.write("proc/205/environ", "HOME=/root\0LD_PRELOAD=/tmp/x.so\0");
    // Kernel-thread-like entries with a protected name.
    for pid in [206, 207] {
        tree.process(pid, &sshd);
        fs::remove_file(tree.path(&format!("proc/{pid}/exe"))).unwrap();
        tree.stat(pid, start_of(pid), 0x0020_0000);
    }
    tree.link(OTHER_MOUNT_NS, "proc/206/ns/mnt");
    let set = daemons(&tree, maps(&FakeMap::new(16)));

    let reason = |pid| set.protects(process(pid, "sshd")).map(|p| p.reason);
    assert_eq!(reason(0).as_deref(), Some("pid 0"));
    assert_eq!(reason(1).as_deref(), Some("pid 1"));
    assert_eq!(reason(AGENT).as_deref(), Some("the agent itself"));
    let by_path = format!("protected system process {}", sshd.display());
    assert_eq!(reason(200), Some(by_path));
    assert_eq!(reason(207).as_deref(), Some("protected kernel thread sshd"));
    for pid in [201, 202, 203, 204, 205, 206, 999] {
        assert_eq!(reason(pid), None, "pid {pid}");
    }
}

#[test]
fn the_name_of_the_event_counts_only_where_proc_has_none() {
    let tree = Tree::new();
    tree.dir("proc/300/ns", 0o755);
    tree.link(crate::testing::MOUNT_NS, "proc/300/ns/mnt");
    tree.stat(300, 1, 0x0020_0000);
    let set = daemons(&tree, maps(&FakeMap::new(16)));
    // The live name was not protected, so the namespace and the flags were never read.
    assert_eq!(set.protects(process(300, "sshd")), None);
}

#[test]
fn a_self_check_fills_the_kernel_set_and_reports_it() {
    let tree = Tree::new();
    let sshd = tree.file("sys/sshd", 0o755);
    let loose = tree.file("sys/dockerd", 0o775);
    tree.process(200, &sshd);
    tree.process(201, &loose);
    let tgids = FakeMap::new(16);
    let set = daemons(&tree, maps(&tgids));
    assert!(set.has_kernel_set());
    assert_eq!(set.kernel_entries(), 0);

    let check = set.self_check();
    assert_eq!(tgids.entries(), [(200, start_of(200))]);
    assert_eq!(set.kernel_entries(), 1);
    assert_eq!(set.refused_forks(), 0);
    let expected = SelfCheck {
        kernel_set: true,
        kernel_entries: 1,
        matched: 1,
        untrusted: vec![loose.to_str().unwrap().to_owned()],
        ..SelfCheck::default()
    };
    assert_eq!(check, expected);
}

#[test]
fn without_the_kernel_set_a_self_check_only_scans() {
    let tree = Tree::new();
    let sshd = tree.file("sys/sshd", 0o755);
    tree.process(200, &sshd);
    let maps = ProtectMaps {
        tgids: None,
        images: None,
        fork_budget: None,
    };
    let set = daemons(&tree, maps);
    set.prime();
    let check = set.self_check();
    assert!(!check.kernel_set && !set.has_kernel_set());
    assert_eq!((check.matched, check.kernel_entries), (1, 0));
    assert_eq!(check.scan_error, None);
    set.allow_inheritance();
}

#[test]
fn a_self_check_names_what_it_could_not_read() {
    let tree = Tree::new();
    // Init's unit directory cannot be told from a private cgroup namespace.
    tree.link("cgroup:[4026532500]", "proc/self/ns/cgroup");
    tree.link(tree.dir("host", 0o755), "proc/1/root");
    let set = ProtectedSet::new(
        tree.host(),
        &settings(&[], &[], false),
        maps(&FakeMap::new(16)),
        AGENT,
    );
    let check = set.self_check();
    assert_eq!(check.unit_unavailable.len(), 4, "{check:?}");
    assert!(!check.proc_denied, "a missing exe link is not a refusal");

    let mut host = tree.host();
    host.proc_root = tree.path("missing");
    let maps = ProtectMaps {
        tgids: None,
        images: None,
        fork_budget: None,
    };
    let check = ProtectedSet::new(host, &settings(&[], &[], false), maps, AGENT).self_check();
    assert!(
        check
            .scan_error
            .is_some_and(|error| error.starts_with("open "))
    );
}

#[test]
fn a_refused_exe_link_of_init_is_reported() {
    // Root reads through any directory mode.
    if uid() == 0 {
        return;
    }
    let tree = Tree::new();
    tree.process(1, "/usr/lib/systemd/systemd".as_ref());
    let set = daemons(&tree, maps(&FakeMap::new(16)));
    mode(&tree.path("proc/1"), 0);
    let check = set.self_check();
    mode(&tree.path("proc/1"), 0o755);
    assert!(check.proc_denied, "{check:?}");
}

#[tokio::test]
async fn a_set_is_filled_before_start_returns() {
    let tgids = FakeMap::new(1024);
    let (set, background) =
        ProtectedSet::start(settings(&[], &[], false), maps(&tgids), std::process::id()).unwrap();
    assert!(set.has_kernel_set());
    assert_eq!(set.kernel_entries(), tgids.entries().len());
    assert!(set.protects(process(1, "")).is_some());
    set.allow_inheritance();
    background.stop().await;
}

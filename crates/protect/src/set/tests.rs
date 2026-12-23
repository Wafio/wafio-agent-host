use std::{
    fs,
    io::{ErrorKind, Read},
    path::Path,
    process::{Child, Command, Stdio},
};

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

/// A running copy of the shell that waits on its standard input, known to the tree by its real process id.
struct Running(Child);

impl Running {
    fn start(tree: &Tree, program: &Path) -> Self {
        let mut child = loop {
            let spawned = Command::new(program)
                .args(["-c", "echo; read line"])
                .env_clear()
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn();
            match spawned {
                // Another test may have forked while the copy was still open for writing.
                Err(error) if error.kind() == ErrorKind::ExecutableFileBusy => continue,
                spawned => break spawned.unwrap(),
            }
        };
        // The spawn can return while the child still shows this binary; its first line shows that the shell runs.
        let stdout = child.stdout.as_mut().unwrap();
        stdout.read_exact(&mut [0]).unwrap();
        tree.link(
            format!("/proc/{}", child.id()),
            &format!("proc/{}", child.id()),
        );
        Self(child)
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        _ = self.0.kill();
        _ = self.0.wait();
    }
}

#[test]
fn a_replaced_binary_stays_protected_and_a_file_that_only_reads_as_one_does_not() {
    let tree = Tree::over_proc();
    let program = tree.path("sys/agentd");
    let marked = tree.path("sys/agentd (deleted)");
    tree.dir("sys", 0o755);
    for copy in [&program, &marked] {
        fs::copy("/bin/sh", copy).unwrap();
        mode(copy, 0o755);
    }
    let settings = settings(&[], &[&tree.text("sys/agentd")], true);
    let set = ProtectedSet::new(tree.host(), &settings, maps(&FakeMap::new(16)), AGENT);
    let real = Running::start(&tree, &program);
    let posing = Running::start(&tree, &marked);
    set.refresh_paths();
    let reason = |child: &Running| set.protects(process(child.0.id(), "")).map(|p| p.reason);
    let expected = format!("protected executable {}", program.display());
    assert_eq!(reason(&real).as_deref(), Some(expected.as_str()));
    assert_eq!(reason(&posing), None);

    fs::remove_file(&program).unwrap();
    assert_eq!(reason(&real), Some(expected));
    assert_eq!(reason(&posing), None);
}

/// Replaces `program` as a package upgrade does, after giving the old file a second name.
fn upgrade(tree: &Tree, program: &Path) {
    fs::hard_link(program, tree.path("sys/backup")).unwrap();
    let new = tree.path("sys/new");
    fs::copy("/bin/sh", &new).unwrap();
    mode(&new, 0o755);
    fs::rename(new, program).unwrap();
}

#[test]
fn a_replaced_binary_with_a_backup_name_stays_protected_once_a_refresh_saw_its_file() {
    let tree = Tree::over_proc();
    let program = tree.path("sys/agentd");
    tree.dir("sys", 0o755);
    fs::copy("/bin/sh", &program).unwrap();
    mode(&program, 0o755);
    let settings = settings(&[], &[&tree.text("sys/agentd")], true);
    let tgids = FakeMap::new(16);
    let set = ProtectedSet::new(tree.host(), &settings, maps(&tgids), AGENT);
    // The refresh sees the file at the path; the process starts after it.
    set.self_check();
    let real = Running::start(&tree, &program);
    upgrade(&tree, &program);

    let pid = real.0.id();
    assert!(set.protects(process(pid, "")).is_some());
    set.self_check();
    set.self_check();
    assert_eq!(tgids.entries().len(), 1);
    // A name left is no proof of a replaced image to a set that never saw the file.
    let fresh = ProtectedSet::new(tree.host(), &settings, maps(&FakeMap::new(16)), AGENT);
    fresh.refresh_paths();
    assert_eq!(fresh.protects(process(pid, "")), None);
}

#[test]
fn a_replaced_daemon_with_a_backup_name_stays_protected_once_a_refresh_saw_it_run() {
    let tree = Tree::new();
    let sshd = tree.file("sys/sshd", 0o755);
    tree.process(200, &sshd);
    let tgids = FakeMap::new(16);
    let set = daemons(&tree, maps(&tgids));
    set.self_check();
    // In the fake tree the old file takes the name that the link of a replaced image shows.
    let marked = tree.path("sys/sshd (deleted)");
    fs::rename(&sshd, &marked).unwrap();
    tree.file("sys/sshd", 0o755);
    tree.link(&marked, "proc/200/exe");

    assert!(set.protects(process(200, "sshd")).is_some());
    set.self_check();
    assert_eq!(tgids.entries(), [(200, start_of(200))]);
    // Another root file under that name was never verified at the path.
    fs::rename(tree.file("sys/other", 0o755), &marked).unwrap();
    assert_eq!(set.protects(process(200, "sshd")), None);
}

#[test]
fn a_file_change_rewrites_the_images_and_no_process_ids() {
    let tree = Tree::new();
    let sshd = tree.file("sys/sshd", 0o755);
    tree.process(200, &sshd);
    let (tgids, images) = (FakeMap::new(16), FakeMap::new(16));
    let maps = ProtectMaps {
        tgids: Some(tgids.boxed()),
        images: Some(images.boxed()),
        fork_budget: None,
    };
    daemons(&tree, maps).refresh_on_change(None);
    assert_eq!(tgids.entries(), []);
    assert_eq!(images.entries().len(), 1);
}

#[test]
fn a_traced_process_is_protected_only_when_it_is_root() {
    let tree = Tree::new();
    let daemon = tree.file("opt/agentd", 0o755);
    for (pid, uid, tracer) in [(200, 1000, 0), (201, 1000, 7), (202, 0, 7)] {
        tree.process(pid, &daemon);
        tree.write(
            &format!("proc/{pid}/status"),
            &format!("Uid:\t{uid}\t{uid}\t{uid}\t{uid}\nTracerPid:\t{tracer}\n"),
        );
    }
    let settings = settings(&[], &[daemon.to_str().unwrap()], true);
    let set = ProtectedSet::new(tree.host(), &settings, maps(&FakeMap::new(16)), AGENT);
    set.refresh_paths();
    let protected = |pid| set.protects(process(pid, "")).is_some();
    assert!(protected(200));
    assert!(!protected(201), "its tracer can make it run anything");
    assert!(protected(202), "only root can trace it");
}

#[test]
fn a_glance_tells_all_but_the_processes_that_run_a_file_by_a_protected_name() {
    let tree = Tree::new();
    let sshd = tree.file("sys/sshd", 0o755);
    tree.process(200, &sshd);
    tree.process(201, &tree.file("sys/curl", 0o755));
    tree.process(202, &sshd);
    fs::remove_file(tree.path("proc/202/exe")).unwrap();
    tree.stat(202, start_of(202), 0x0020_0000);
    let set = daemons(&tree, maps(&FakeMap::new(16)));

    let protected = |reason: &str| {
        Glance::Protected(Protection {
            reason: reason.to_owned(),
        })
    };
    let glance = |pid| set.glance(process(pid, "sshd"));
    assert_eq!(glance(1), protected("pid 1"));
    assert_eq!(glance(AGENT), protected("the agent itself"));
    assert_eq!(glance(200), Glance::Candidate);
    assert_eq!(glance(201), Glance::Unprotected);
    assert_eq!(glance(202), protected("protected kernel thread sshd"));
    assert_eq!(glance(999), Glance::Unprotected);
}

/// A FIFO that nobody writes to stands for a process that holds its memory lock.
#[test]
fn the_environment_is_not_read_by_a_glance_nor_for_a_process_that_fails_another_check() {
    let tree = Tree::new();
    let sshd = tree.file("sys/sshd", 0o755);
    tree.process(200, &sshd);
    tree.status(200, 1000, 2);
    let environ = tree.path("proc/200/environ");
    fs::remove_file(&environ).unwrap();
    rustix::fs::mknodat(
        rustix::fs::CWD,
        &environ,
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::RUSR,
        0,
    )
    .unwrap();
    let set = daemons(&tree, maps(&FakeMap::new(16)));
    assert_eq!(set.glance(process(200, "sshd")), Glance::Candidate);
    assert_eq!(set.protects(process(200, "sshd")), None);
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

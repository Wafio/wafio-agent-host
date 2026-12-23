use std::{
    fs,
    os::unix::fs::MetadataExt,
    sync::{Arc, Mutex},
};

use rustix::io::Errno;
use wafio_host_bpf::abi::{PROTECT_ANY, PROTECT_KEEP_ON_SETUID, PROTECT_ROOT, PROTECT_UNIT};

use super::*;
use crate::{
    leads::Leads,
    scan::scan,
    testing::{GENERATION, OTHER_MOUNT_NS, Tree, mode, settings, start_of, stat_line},
};

fn roster(tree: &Tree, names: &[&str], exe_paths: &[&str]) -> Roster {
    Roster::new(&settings(names, exe_paths, true), &tree.host().exe_dirs)
}

fn inode(path: &Path) -> u64 {
    fs::metadata(path).unwrap().ino()
}

/// Inode to flags of each image.
fn flags(images: &BTreeMap<ProtectedImageKey, ProtectedImage>) -> BTreeMap<u64, u64> {
    images
        .iter()
        .map(|(key, value)| (key.ino, value.flags))
        .collect()
}

fn verified(tree: &Tree, roster: &Roster) -> Vec<Verified> {
    let leads = Leads::walk(&tree.host(), roster);
    scan(&tree.host(), roster, &leads, 9999).unwrap().found
}

#[test]
fn a_name_counts_in_every_searched_directory_and_a_configured_path_wins() {
    let tree = Tree::new();
    let mut host = tree.host();
    host.image_dirs = vec!["/usr/sbin/".into(), "/usr/lib/openssh/".into()];
    let mut roster = roster(
        &tree,
        &["sshd", "agentd"],
        &["/usr/sbin/agentd", "/opt/unit/agent"],
    );
    roster
        .units
        .insert("/usr/lib/openssh/agentd".into(), "a.service".into());
    roster
        .units
        .insert("/opt/unit/agent".into(), "b.service".into());
    let paths = trusted_paths(&host, &roster);
    let found: Vec<(&str, u64)> = paths
        .iter()
        .map(|(path, value)| (path.to_str().unwrap(), value.flags))
        .collect();
    let by_name = PROTECT_ROOT | PROTECT_KEEP_ON_SETUID;
    assert_eq!(
        found,
        [
            ("/opt/unit/agent", PROTECT_UNIT),
            ("/usr/lib/openssh/sshd", by_name),
            ("/usr/sbin/agentd", PROTECT_ANY),
            ("/usr/sbin/sshd", by_name),
        ]
    );
    // A unit the kernel could not compare leaves the path out.
    roster
        .units
        .insert("/opt/unit/agent".into(), "u".repeat(47));
    assert!(!trusted_paths(&host, &roster).contains_key(OsStr::new("/opt/unit/agent")));
}

#[test]
fn the_set_merges_the_paths_the_processes_and_what_init_holds() {
    let tree = Tree::new();
    let sshd = tree.file("sys/sshd", 0o755);
    let agent = tree.file("opt/agentd", 0o755);
    // Replaced on disk: the path holds a new file, the process and init still run the old ones.
    let running = tree.file("old/sshd", 0o755);
    let held = tree.file("old/held", 0o755);
    let roster = roster(&tree, &["sshd"], &[agent.to_str().unwrap()]);
    tree.process(100, &sshd);
    let mut processes = verified(&tree, &roster);
    let replaced = Verified {
        tgid: 101,
        start_ticks: start_of(101),
        file: FileInfo::of_path(&running),
        ..processes[0].clone()
    };
    tree.process(101, &running);
    processes.push(replaced);
    tree.dir("proc/1/fd", 0o755);
    // A link that init holds reads as the trusted path, deleted.
    tree.link(format!("{} (deleted)", sshd.display()), "proc/1/fd/3");
    tree.link(&held, "proc/1/fd/4");

    let images = kernel_images(&tree.host(), &roster, &processes);
    let by_name = PROTECT_ROOT | PROTECT_KEEP_ON_SETUID;
    let expected: BTreeMap<u64, u64> = [
        (inode(&sshd), by_name),
        (inode(&agent), PROTECT_ANY),
        (inode(&running), by_name),
    ]
    .into();
    assert_eq!(
        flags(&images),
        expected,
        "the file at fd 4 is at no trusted path"
    );
    assert!(images.keys().all(|key| key.r#gen == GENERATION));
}

#[test]
fn init_holding_a_replaced_file_keeps_it_while_its_directory_is_trusted() {
    let tree = Tree::over_proc();
    let executor = tree.file("sys/systemd-executor", 0o755);
    let held = fs::File::open(&executor).unwrap();
    fs::remove_file(&executor).unwrap();
    let roster = roster(&tree, &["systemd-executor"], &[]);
    let images = kernel_images(&tree.host(), &roster, &[]);
    assert_eq!(
        flags(&images).keys().copied().collect::<Vec<_>>(),
        [held.metadata().unwrap().ino()]
    );
    mode(&tree.path("sys"), 0o775);
    assert!(kernel_images(&tree.host(), &roster, &[]).is_empty());
}

#[test]
fn without_init_only_the_verified_processes_remain() {
    let tree = Tree::new();
    let sshd = tree.file("sys/sshd", 0o755);
    tree.file("sys/nginx", 0o755);
    let roster = roster(&tree, &["sshd", "nginx"], &[]);
    tree.process(100, &sshd);
    let processes = verified(&tree, &roster);
    tree.write(
        "proc/100/mountinfo",
        &fs::read_to_string("/proc/self/mountinfo").unwrap(),
    );
    tree.link(OTHER_MOUNT_NS, "proc/100/ns/mnt");
    fs::remove_file(tree.path("proc/1/root")).unwrap();
    let images = kernel_images(&tree.host(), &roster, &processes);
    assert_eq!(
        flags(&images).keys().copied().collect::<Vec<_>>(),
        [inode(&sshd)]
    );
    // Its namespace is not init's, so without a table of its own the file has no key.
    fs::remove_file(tree.path("proc/100/mountinfo")).unwrap();
    assert!(kernel_images(&tree.host(), &roster, &processes).is_empty());
}

#[test]
fn a_process_that_changed_since_the_scan_adds_nothing() {
    let tree = Tree::new();
    let program = tree.file("elsewhere/sshd", 0o755);
    let other = tree.file("elsewhere/other", 0o755);
    let roster = roster(&tree, &[], &[program.to_str().unwrap()]);
    tree.process(100, &program);
    let processes = verified(&tree, &roster);
    let images = |host: &Host| {
        // Without init's root only the process can list the file.
        fs::remove_file(tree.path("proc/1/root")).unwrap();
        let images = kernel_images(host, &roster, &processes);
        tree.link("/", "proc/1/root");
        images
    };
    assert_eq!(images(&tree.host()).len(), 1);

    tree.stat(100, start_of(100) + 1, 0);
    assert!(images(&tree.host()).is_empty(), "the id was reused");
    tree.stat(100, start_of(100), 0);
    tree.link(&other, "proc/100/exe");
    assert!(images(&tree.host()).is_empty(), "the process ran exec");
    tree.link(&program, "proc/100/exe");

    // Reused between the read of the image and the second look at the start time.
    let mut host = tree.host();
    let stat = tree.path("proc/100/stat");
    host.generation = Box::new(move |_| {
        fs::write(&stat, stat_line("x", 1, 0)).unwrap();
        Ok(GENERATION)
    });
    assert!(images(&host).is_empty());
}

#[test]
fn the_host_reads_the_generation_the_filesystem_has() {
    let tree = Tree::new();
    let sshd = tree.file("sys/sshd", 0o755);
    let file = open_file(&sshd).unwrap();
    let on_disk = wafio_host_bpf::inode_generation(file.as_fd());
    assert_eq!((Host::linux().generation)(file.as_fd()), on_disk);
    let Ok(generation) = on_disk else {
        assert_eq!(on_disk, Err(Errno::NOTTY));
        return;
    };
    let mut host = tree.host();
    host.generation = Host::linux().generation;
    let images = kernel_images(&host, &roster(&tree, &["sshd"], &[]), &[]);
    let keys: Vec<(u64, u32)> = images.keys().map(|key| (key.ino, key.r#gen)).collect();
    assert_eq!(keys, [(inode(&sshd), generation)]);
}

#[test]
fn a_file_is_left_out_when_its_generation_cannot_be_read() {
    let tree = Tree::new();
    tree.file("sys/sshd", 0o755);
    let roster = roster(&tree, &["sshd"], &[]);
    let reads = Arc::new(Mutex::new(0));
    let mut host = tree.host();
    let counted = Arc::clone(&reads);
    host.generation = Box::new(move |_| {
        *counted.lock().unwrap() += 1;
        Err(Errno::IO)
    });
    assert!(kernel_images(&host, &roster, &[]).is_empty());
    assert_eq!(*reads.lock().unwrap(), 1);
    // No generation at all is trusted only on a read-only filesystem, which the test tree is not.
    host.generation = Box::new(|_| Err(Errno::NOTTY));
    assert!(kernel_images(&host, &roster, &[]).is_empty());
}

#[test]
fn the_set_is_the_same_without_openat2() {
    let tree = Tree::new();
    tree.file("sys/sshd", 0o755);
    tree.link(tree.path("sys/sshd"), "sys/linked");
    let roster = roster(&tree, &["sshd", "linked"], &[]);
    let mut host = tree.host();
    let with = kernel_images(&host, &roster, &[]);
    host.openat2 = false;
    assert_eq!(kernel_images(&host, &roster, &[]), with);
    assert_eq!(with.len(), 1, "a name takes no link");
}

/// The key of this test binary, against what the kernel itself says in the maps of the process.
#[test]
fn the_device_and_inode_are_those_the_kernel_shows() {
    let tree = Tree::new();
    let program = std::env::current_exe().unwrap();
    let file = open_file(&program).unwrap();
    let mounts = mounts::read("/proc/self/mountinfo".as_ref()).unwrap();
    let mut host = tree.host();
    host.trust.uid = fs::metadata(&program).unwrap().uid();
    mode(&program, 0o755);
    let key = image::key_of_file(&host, file.as_fd(), &mounts).unwrap();
    let maps = fs::read_to_string("/proc/self/maps").unwrap();
    let line = maps
        .lines()
        .find(|line| line.ends_with(program.to_str().unwrap()))
        .unwrap();
    let mut fields = line.split_whitespace().skip(3);
    let (major, minor) = fields.next().unwrap().split_once(':').unwrap();
    let hex = |text| u32::from_str_radix(text, 16).unwrap();
    assert_eq!(key.dev, hex(major) << 20 | hex(minor));
    assert_eq!(key.ino.to_string(), fields.next().unwrap());
}

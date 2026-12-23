//! Which listeners count as SSH.

use std::os::unix::fs::{MetadataExt, symlink};

use super::*;

const TCP: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1111 1 0000000000000000 100 0 0 10 0
   1: 00000000:08AE 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2222 1 0000000000000000 100 0 0 10 0
   2: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 3333 1 0000000000000000 100 0 0 10 0
   3: 0A00000A:0016 0B00000A:D431 01 00000000:00000000 02:00000000 00000000     0        0 1111 1 0000000000000000 20 4 30 10 -1
   4: garbage
";

#[test]
fn only_the_listening_sockets_of_the_daemon_count() {
    let mut ports = Vec::new();
    listen_ports(TCP.as_bytes(), &HashSet::from([1111, 2222]), &mut ports);
    assert_eq!(ports, [22, 2222]);
}

#[test]
fn a_socket_link_names_its_inode() {
    for (link, inode) in [
        ("socket:[4242]", Some(4242)),
        ("pipe:[1]", None),
        ("socket:[x]", None),
        ("socket:[12", None),
    ] {
        assert_eq!(socket_inode(Path::new(link)), inode, "{link}");
    }
}

#[test]
fn the_name_and_the_executable_have_to_agree() {
    for (comm, executable, daemon) in [
        ("sshd", "/usr/sbin/sshd", true),
        ("sshd", "/usr/sbin/sshd (deleted)", true),
        ("dropbear", "/usr/sbin/dropbear", true),
        ("sshd", "/opt/openssh/sbin/sshd", true),
        ("sshd", "/tmp/evil", false),
        ("evil", "/usr/sbin/sshd", false),
        ("sshd-session", "/usr/lib/openssh/sshd-session", false),
    ] {
        assert_eq!(
            is_daemon(comm, Path::new(executable)),
            daemon,
            "{comm} {executable}"
        );
    }
}

#[test]
fn a_process_of_another_owner_is_not_the_daemon() {
    let proc = tempfile::tempdir().unwrap();
    let daemon = proc.path().join("812");
    fs::create_dir_all(daemon.join("fd")).unwrap();
    fs::create_dir_all(proc.path().join("net")).unwrap();
    fs::write(daemon.join("comm"), "sshd\n").unwrap();
    symlink("/usr/sbin/sshd", daemon.join("exe")).unwrap();
    symlink("socket:[2222]", daemon.join("fd/3")).unwrap();
    fs::write(proc.path().join("net/tcp"), TCP).unwrap();
    let owner = fs::metadata(&daemon).unwrap().uid();

    assert_eq!(scan(proc.path(), owner), [2222]);
    assert!(scan(proc.path(), owner.wrapping_add(1)).is_empty());
}

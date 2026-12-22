use super::*;
use crate::testing::{Tree, stat_line};

#[test]
fn a_stat_field_is_counted_from_the_last_parenthesis() {
    for comm in ["sleep", "a b", "x) S 1 2 (y", ")"] {
        let line = stat_line(comm, 98765, 9);
        assert_eq!(stat_field(line.as_bytes(), 22), Some(98765), "{comm}");
        assert_eq!(stat_field(line.as_bytes(), 9), Some(9), "{comm}");
    }
    let words = format!("4321 (sleep) {}", "x ".repeat(25));
    for bad in ["", "4321 sleep S 1", "4321 (sleep) S 1 2 3", &words] {
        assert_eq!(stat_field(bad.as_bytes(), 22), None, "{bad}");
    }
}

#[test]
fn a_loader_variable_with_a_value_is_an_injection() {
    let tree = Tree::new();
    for (environment, injected) in [
        ("", false),
        ("PATH=/usr/bin\0HOME=/root\0", false),
        ("LD_PRELOAD=\0", false),
        ("XLD_PRELOAD=/x.so\0", false),
        ("PATH=/usr/bin\0LD_PRELOAD=/x.so\0", true),
        ("LD_AUDIT=/x.so", true),
        ("LD_LIBRARY_PATH=/tmp\0", true),
    ] {
        tree.write("p/environ", environment);
        assert_eq!(
            loader_injection(&tree.path("p")),
            injected,
            "{environment:?}"
        );
    }
    assert!(!loader_injection(&tree.path("missing")));
}

#[test]
fn an_environment_too_long_to_check_counts_as_injected() {
    let tree = Tree::new();
    tree.write("p/environ", &"A".repeat(ENVIRON as usize + 1));
    assert!(loader_injection(&tree.path("p")));
}

#[test]
fn only_four_root_uids_are_root() {
    let tree = Tree::new();
    for (status, uids) in [
        ("Uid:\t0\t0\t0\t0\n", Check::Yes),
        ("Uid:\t1000\t0\t0\t0\n", Check::No),
        ("Uid:\t0\t0\t0\t1000\n", Check::No),
        ("Uid:\n", Check::Unknown),
        ("Name:\tx\n", Check::Unknown),
    ] {
        tree.write("p/status", status);
        assert_eq!(root_uids(&tree.path("p")), uids, "{status:?}");
    }
    assert_eq!(root_uids(&tree.path("missing")), Check::Unknown);
}

#[test]
fn a_tracer_or_an_unreadable_status_counts_as_traced() {
    let tree = Tree::new();
    for (status, seen) in [
        ("TracerPid:\t0\n", false),
        ("Name:\tx\n", false),
        ("TracerPid:\t4711\n", true),
    ] {
        tree.write("p/status", status);
        assert_eq!(traced(&tree.path("p")), seen, "{status:?}");
    }
    assert!(traced(&tree.path("missing")));
}

#[test]
fn reads_the_parent_the_name_and_the_task_flags() {
    let tree = Tree::new();
    tree.write("p/status", "Name:\tx\nPPid:\t1\n");
    assert!(parent_is_init(&tree.path("p")));
    tree.write("p/status", "Name:\tx\nPPid:\t12\n");
    assert!(!parent_is_init(&tree.path("p")));
    tree.write("p/comm", "sshd\n\0\0");
    assert_eq!(comm(&tree.path("p")), b"sshd");
    tree.write("p/stat", &stat_line("kworker", 5, KERNEL_THREAD));
    assert_eq!(kernel_thread(&tree.path("p")), Check::Yes);
    assert_eq!(start_ticks(&tree.path("p")), Some(5));
    tree.write("p/stat", &stat_line("sshd", 5, 0x0040_0000));
    assert_eq!(kernel_thread(&tree.path("p")), Check::No);
    assert_eq!(kernel_thread(&tree.path("missing")), Check::Unknown);
}

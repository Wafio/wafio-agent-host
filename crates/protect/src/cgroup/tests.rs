use super::*;
use crate::testing::{CGROUP_NS, Tree};

const UNIT: &str = "wafio-waf-agent.service";
const SLICE: &str = "/system.slice/wafio-waf-agent.service";

#[test]
fn takes_the_unified_line_or_the_systemd_line_of_v1() {
    let tree = Tree::new();
    let hybrid =
        format!("12:cpu,cpuacct:/system.slice/other.service\n1:name=systemd:{SLICE}\n0::{SLICE}\n");
    for (content, path) in [
        (format!("0::{SLICE}\n"), Some(SLICE)),
        (hybrid, Some(SLICE)),
        (
            format!("12:cpu,cpuacct:/user.slice\n1:name=systemd:{SLICE}\n"),
            Some(SLICE),
        ),
        ("4:pids:/system.slice/x.service\n".to_owned(), None),
        ("0::/\n".to_owned(), Some("/")),
        (String::new(), None),
        ("garbage\n::\n0:\n1:name=systemd\n".to_owned(), None),
    ] {
        tree.write("cgroup", &content);
        assert_eq!(
            from_file(&tree.path("cgroup")).as_deref(),
            path,
            "{content:?}"
        );
    }
    assert_eq!(from_file(&tree.path("missing")), None);
}

#[test]
fn a_private_namespace_asks_the_member_list_of_the_unit() {
    for hierarchy in HIERARCHIES {
        let tree = Tree::new();
        let proc_root = tree.path("proc");
        tree.link("cgroup:[4026532500]", "proc/self/ns/cgroup");
        tree.link(tree.dir("host", 0o755), "proc/1/root");
        tree.write("proc/108/cgroup", &format!("0::/../..{SLICE}\n"));
        assert!(!unit_check_available(&proc_root));
        assert_eq!(of_process(&proc_root, 108, UNIT), None);

        tree.write(
            &format!("host/{hierarchy}{SLICE}/cgroup.procs"),
            "42\n108\n",
        );
        assert!(unit_check_available(&proc_root), "{hierarchy}");
        assert_eq!(of_process(&proc_root, 108, UNIT).as_deref(), Some(SLICE));
        // Not listed: whatever its own cgroup file says.
        tree.write("proc/10/cgroup", &format!("0::{SLICE}\n"));
        assert_eq!(of_process(&proc_root, 10, UNIT), None);
    }
}

#[test]
fn the_namespace_of_init_reads_the_cgroup_of_the_process() {
    let tree = Tree::new();
    let proc_root = tree.path("proc");
    assert!(unit_check_available(&proc_root));
    tree.write("proc/108/cgroup", &format!("0::{SLICE}\n"));
    assert_eq!(of_process(&proc_root, 108, UNIT).as_deref(), Some(SLICE));
    // An unreadable namespace link counts as shared.
    std::fs::remove_file(tree.path("proc/self/ns/cgroup")).unwrap();
    assert_eq!(of_process(&proc_root, 108, UNIT).as_deref(), Some(SLICE));
    tree.link(CGROUP_NS, "proc/self/ns/cgroup");
}

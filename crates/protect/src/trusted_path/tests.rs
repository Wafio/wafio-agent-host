use std::{fs, path::PathBuf};

use super::*;
use crate::testing::{Tree, mode, uid};

/// ```text
/// releases/v1/agentd      the file the root-only paths lead to
/// opt/app/current         link to releases/v1 (absolute)
/// opt/app/bin/agentd      link to ../current/agentd (relative, with "..")
/// loose/                  group-writable, holds a link to the file
/// loose-dir/              writable by everyone, holds a link to releases/v1
/// ```
pub(crate) fn walk_tree() -> Tree {
    let tree = Tree::new();
    tree.file("root/releases/v1/agentd", 0o755);
    tree.file("root/releases/v1/open", 0o775);
    tree.file("outside/agentd", 0o755);
    for (target, link) in [
        ("/releases/v1", "root/opt/app/current"),
        ("../current/agentd", "root/opt/app/bin/agentd"),
        (
            "../../../../../../releases/v1/agentd",
            "root/opt/app/bin/high",
        ),
        ("../../../../outside/agentd", "root/opt/app/bin/outside"),
        ("/loose", "root/opt/app/shared"),
        ("b", "root/loop/a"),
        ("a", "root/loop/b"),
    ] {
        tree.link(target, link);
    }
    tree.dir("root/loose", 0o755);
    tree.link("/releases/v1/agentd", "root/loose/agentd");
    tree.file("root/loose/inner/agentd", 0o755);
    tree.dir("root/loose", 0o775);
    tree.dir("root/loose-dir", 0o755);
    tree.link("/releases/v1", "root/loose-dir/current");
    tree.dir("root/loose-dir", 0o777);
    // A chain of 40 links reaches the file, one of 41 does not.
    for length in [40, 41] {
        for link in 1..=length {
            let target = if link == length {
                "/releases/v1/agentd".to_owned()
            } else {
                format!("l{}", link + 1)
            };
            tree.link(target, &format!("root/chain{length}/l{link}"));
        }
    }
    tree
}

fn open_root(tree: &Tree) -> OwnedFd {
    open(
        tree.path("root"),
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .unwrap()
}

/// Descriptors of this process that point into the tree.
fn open_into(tree: &Tree) -> usize {
    fs::read_dir("/proc/self/fd")
        .unwrap()
        .filter_map(|entry| fs::read_link(entry.ok()?.path()).ok())
        .filter(|target| target.starts_with(&tree.base))
        .count()
}

#[test]
fn follows_links_only_out_of_directories_that_root_alone_writes() {
    let tree = walk_tree();
    let trust = tree.host().trust;
    let root = open_root(&tree);
    // The paths of the fixture are those inside `root`, so its own ancestors are never walked.
    let walked = |path: &str| {
        walk(&trust, root.as_fd(), path.as_ref())
            .map(|(_, resolved)| resolved.into_string().unwrap())
    };
    let leads_to =
        |path: &str, resolved: &str| assert_eq!(walked(path), Ok(resolved.to_owned()), "{path}");
    let stops_at = |path: &str, stop: &str| {
        assert_eq!(
            walked(path),
            Err(WalkError::Untrusted(stop.into())),
            "{path}"
        );
    };
    let fails = |path: &str, errno: Errno| {
        assert_eq!(walked(path), Err(WalkError::Failed(errno)), "{path}")
    };

    for path in [
        "/releases/v1/agentd",
        "releases/v1/agentd",
        "/opt/app/current/agentd",
        "/opt/app/bin/agentd",
        "/opt/app/bin/high",
        "/opt/app/bin/../current/./agentd",
        "/chain40/l1",
    ] {
        leads_to(path, "/releases/v1/agentd");
    }
    leads_to("/opt/app/current", "/releases/v1");
    leads_to("/", "/");
    leads_to("/releases/..", "/");
    leads_to("/../..", "/");
    fails("/opt/app/bin/outside", Errno::NOENT);
    fails("/releases/v1/agentd/x", Errno::NOTDIR);
    fails("/releases/v1/missing", Errno::NOENT);
    fails("/loose/missing", Errno::NOENT);
    fails("/loose/inner/missing", Errno::NOENT);
    fails("/loop/a", Errno::LOOP);
    fails("/chain41/l1", Errno::LOOP);
    stops_at("/loose/agentd", "/loose");
    stops_at("/loose-dir/current/agentd", "/loose-dir");
    stops_at("/opt/app/shared/agentd", "/loose");
    stops_at("/loose/inner/agentd", "/loose");
    stops_at("/releases/v1/open", "/releases/v1/open");
    stops_at("/loose", "/loose");

    assert_eq!(open_into(&tree), 1, "only the root stays open");
}

#[test]
fn an_owner_that_is_not_trusted_stops_the_walk_at_once() {
    let tree = walk_tree();
    let mut trust = tree.host().trust;
    trust.uid = uid() + 1;
    let root = open_root(&tree);
    let walked = walk(&trust, root.as_fd(), "/releases/v1/agentd".as_ref());
    assert_eq!(walked.err(), Some(WalkError::Untrusted("/".into())));
}

#[test]
fn the_system_directories_take_no_link_with_or_without_openat2() {
    let tree = walk_tree();
    let root = open_root(&tree);
    let mut host = tree.host();
    for openat2 in [true, false] {
        host.openat2 = openat2;
        let opens = |path: &str| trusted_dir(&host, root.as_fd(), path.as_ref(), false).is_some();
        assert!(opens("/releases/v1/"), "openat2 {openat2}");
        assert!(!opens("/opt/app/current"), "openat2 {openat2}");
        assert!(
            !opens("/releases/v1/agentd"),
            "openat2 {openat2}: not a directory"
        );
        assert!(!opens("/loose"), "openat2 {openat2}: writable by the group");
        assert!(open_trusted(&host, root.as_fd(), "/releases/v1/agentd".as_ref(), false).is_some());
        assert!(open_trusted(&host, root.as_fd(), "/opt/app/bin/agentd".as_ref(), false).is_none());
        assert!(open_trusted(&host, root.as_fd(), "/opt/app/bin/agentd".as_ref(), true).is_some());
    }
    // The file itself is no link either: this one resolves, so only the open refuses it.
    tree.link("agentd", "root/releases/v1/linked");
    let linked = |follow| open_trusted(&host, root.as_fd(), "/releases/v1/linked".as_ref(), follow);
    assert!(linked(false).is_none() && linked(true).is_some());
    let dots = open_dir_without_links(false, root.as_fd(), &PathBuf::from("/releases/../releases"));
    assert_eq!(dots.err(), Some(Errno::INVAL));
}

#[test]
fn a_followed_directory_must_be_trusted_all_the_way() {
    let tree = walk_tree();
    let root = open_root(&tree);
    let host = tree.host();
    let follows = |path: &str| trusted_dir(&host, root.as_fd(), path.as_ref(), true).is_some();
    assert!(follows("/opt/app/current"));
    assert!(!follows("/loose-dir/current"));
    mode(&tree.path("root/releases"), 0o775);
    assert!(!follows("/opt/app/current"));
}

#[test]
fn a_fifo_at_a_path_never_blocks() {
    let tree = walk_tree();
    let pipe = tree.path("root/releases/v1/pipe");
    rustix::fs::mkfifoat(rustix::fs::CWD, &pipe, Mode::from_raw_mode(0o644)).unwrap();
    let root = open_root(&tree);
    assert!(
        open_trusted(
            &tree.host(),
            root.as_fd(),
            "/releases/v1/pipe".as_ref(),
            false
        )
        .is_some()
    );
}

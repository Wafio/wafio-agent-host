use std::{fs, path::PathBuf};

use super::*;
use crate::testing::{Tree, settings};

struct Fixture {
    tree: Tree,
    host: Host,
    roster: Roster,
}

impl Fixture {
    fn new(names: &[&str], exe_paths: &[&str], tree: Tree) -> Self {
        let host = tree.host();
        let exe_paths: Vec<String> = exe_paths.iter().map(|path| tree.text(path)).collect();
        let exe_paths: Vec<&str> = exe_paths.iter().map(String::as_str).collect();
        let roster = Roster::new(&settings(names, &exe_paths, true), &host.exe_dirs);
        Self { tree, host, roster }
    }

    fn leads(&self) -> Leads {
        Leads::walk(&self.host, &self.roster)
    }

    fn watch(&self) -> Watch {
        Watch::open(&self.host, &self.roster, &self.leads()).unwrap()
    }

    fn armed(&self, watch: &Watch) -> Vec<PathBuf> {
        watch.armed_dirs().into_iter().map(PathBuf::from).collect()
    }
}

/// Reads what is queued; whether any of it matters.
fn drained(watch: &mut Watch) -> bool {
    let mut changed = false;
    while watch.drain().unwrap() {
        changed = true;
    }
    changed
}

#[test]
fn signals_for_the_trusted_names_only() {
    let fixture = Fixture::new(&["sshd"], &[], Tree::new());
    let tree = &fixture.tree;
    let mut watch = fixture.watch();
    assert_eq!(fixture.armed(&watch), [tree.path("sys")]);
    assert!(!drained(&mut watch));

    tree.file("sys/other", 0o755);
    assert!(!drained(&mut watch), "another name");
    let staged = tree.file("staged/sshd", 0o755);
    fs::rename(&staged, tree.path("sys/sshd")).unwrap();
    assert!(drained(&mut watch), "renamed into place");
    fs::write(tree.path("sys/sshd"), "new").unwrap();
    assert!(drained(&mut watch), "written");
    crate::testing::mode(&tree.path("sys/sshd"), 0o700);
    assert!(drained(&mut watch), "attributes");
    fs::remove_file(tree.path("sys/sshd")).unwrap();
    assert!(drained(&mut watch), "removed");
}

#[test]
fn a_directory_that_went_away_is_watched_again_by_the_next_rearm() {
    let fixture = Fixture::new(&["sshd"], &[], Tree::new());
    let tree = &fixture.tree;
    let mut watch = fixture.watch();
    for moved in [false, true] {
        if moved {
            fs::rename(tree.path("sys"), tree.path("gone")).unwrap();
        } else {
            fs::remove_dir(tree.path("sys")).unwrap();
        }
        assert!(drained(&mut watch));
        assert!(fixture.armed(&watch).is_empty());
        assert_eq!(watch.rearm(&fixture.host, &fixture.leads()), 0, "not there");
        tree.dir("sys", 0o755);
        assert_eq!(watch.rearm(&fixture.host, &fixture.leads()), 1);
        assert_eq!(
            watch.rearm(&fixture.host, &fixture.leads()),
            0,
            "armed once"
        );
        tree.file("sys/sshd", 0o755);
        assert!(drained(&mut watch));
        fs::remove_file(tree.path("sys/sshd")).unwrap();
        drained(&mut watch);
    }
}

#[test]
fn a_directory_that_others_can_write_holds_no_trusted_image() {
    let tree = Tree::new();
    tree.file("app/bin/agentd", 0o755);
    tree.dir("app", 0o775);
    tree.dir("sys", 0o775);
    let fixture = Fixture::new(&["sshd"], &["app/bin/agentd"], tree);
    let watch = fixture.watch();
    // `sys` itself is writable; `app/bin` is reached with no link and is root's alone.
    assert_eq!(fixture.armed(&watch), [fixture.tree.path("app/bin")]);
}

#[test]
fn a_retargeted_link_is_watched_at_its_new_target() {
    let tree = Tree::new();
    tree.file("rel1/agentd", 0o755);
    tree.file("rel2/agentd", 0o755);
    tree.link("rel1", "current");
    let fixture = Fixture::new(&[], &["current/agentd"], tree);
    let tree = &fixture.tree;
    let mut watch = fixture.watch();
    // The configured directory is a link, so it is reached by the walk.
    let armed = fixture.armed(&watch);
    assert!(
        armed.contains(&tree.path("current")) && armed.contains(&tree.path("rel1")),
        "{armed:?}"
    );

    tree.link("rel2", "current");
    assert_eq!(
        watch.rearm(&fixture.host, &fixture.leads()),
        2,
        "the name and the new lead"
    );
    drained(&mut watch);
    fs::write(tree.path("rel2/agentd"), "upgraded").unwrap();
    assert!(drained(&mut watch));
}

#[test]
fn the_file_a_configured_link_leads_to_signals_by_its_own_name() {
    let tree = Tree::new();
    tree.file("real/agentd-2.1", 0o755);
    tree.dir("bin", 0o755);
    tree.link(tree.path("real/agentd-2.1"), "bin/agentd");
    let fixture = Fixture::new(&[], &["bin/agentd"], tree);
    let mut watch = fixture.watch();
    assert!(fixture.armed(&watch).contains(&fixture.tree.path("real")));
    fs::write(fixture.tree.path("real/agentd-2.1"), "upgraded").unwrap();
    assert!(drained(&mut watch));
}

#[test]
fn two_names_of_one_directory_share_its_watch() {
    let tree = Tree::new();
    tree.file("real/agentd", 0o755);
    tree.file("next/agentd", 0o755);
    tree.link("real", "alias");
    let fixture = Fixture::new(&[], &["alias/agentd", "real/agentd"], tree);
    let tree = &fixture.tree;
    let mut watch = fixture.watch();
    // Retargeting one name must not take the watch of the other away.
    tree.link("next", "alias");
    watch.rearm(&fixture.host, &fixture.leads());
    drained(&mut watch);
    fs::write(tree.path("real/agentd"), "upgraded").unwrap();
    assert!(drained(&mut watch));
}

#[test]
fn a_watch_needs_the_root_of_init() {
    let fixture = Fixture::new(&["sshd"], &[], Tree::new());
    fs::remove_file(fixture.tree.path("proc/1/root")).unwrap();
    let error = Watch::open(&fixture.host, &fixture.roster, &Leads::default())
        .err()
        .unwrap();
    assert!(
        error.to_string().starts_with("open the root of pid 1: "),
        "{error}"
    );
}

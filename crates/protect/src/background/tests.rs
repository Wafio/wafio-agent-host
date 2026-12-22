use std::{fs, os::unix::fs::MetadataExt};

use wafio_host_bpf::{ProtectMaps, fake::FakeMap};

use super::*;
use crate::testing::{Tree, settings};

#[tokio::test]
async fn changes_within_the_gap_share_one_late_refresh() {
    let start = Instant::now();
    let at = |millis| start + Duration::from_millis(millis);
    let mut gate = ChangeGate::default();
    assert!(gate.changed(at(0)), "the first change refreshes at once");
    gate.refreshed(at(10));
    assert!(!gate.changed(at(300)));
    assert_eq!(gate.due, Some(at(1010)));
    assert!(!gate.changed(at(1500)), "the pending refresh covers it");
    gate.refreshed(at(1600));
    assert!(gate.due.is_none());
    assert!(gate.changed(at(2700)), "after the gap");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_changed_file_reaches_the_kernel_before_the_next_tick() {
    let tree = Tree::new();
    tree.file("sys/sshd", 0o755);
    let images = FakeMap::new(16);
    let maps = ProtectMaps {
        tgids: Some(FakeMap::new(16).boxed()),
        images: Some(images.boxed()),
        fork_budget: None,
    };
    let set = ProtectedSet::new(tree.host(), &settings(&["sshd"], &[], true), maps, 2);
    set.self_check();
    assert_eq!(images.entries().len(), 1);
    let background = Background::spawn(set);
    // Give the task the time to arm its watch.
    tokio::time::sleep(Duration::from_millis(300)).await;

    let staged = tree.file("staged/sshd", 0o755);
    fs::rename(&staged, tree.path("sys/sshd")).unwrap();
    let upgraded = fs::metadata(tree.path("sys/sshd")).unwrap().ino();
    let listed = async {
        while !images.entries().iter().any(|(key, _)| key.ino == upgraded) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(REFRESH_EVERY - Duration::from_secs(2), listed)
        .await
        .expect("the watch refreshes the images");
    background.stop().await;
}

#[tokio::test]
async fn without_a_kernel_set_there_is_nothing_to_refresh() {
    let tree = Tree::new();
    let maps = ProtectMaps {
        tgids: None,
        images: None,
        fork_budget: None,
    };
    let set = ProtectedSet::new(tree.host(), &settings(&[], &[], false), maps, 2);
    let background = Background::spawn(set);
    background.stop().await;
}

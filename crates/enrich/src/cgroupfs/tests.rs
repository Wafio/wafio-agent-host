use std::{collections::BTreeMap, fs, os::unix::fs::symlink, path::Path};

use serde::Deserialize;
use serde_json::json;
use wafio_host_golden::{Case, load};

use super::*;
use crate::testing::mkdirs;

#[test]
fn walk_matches_the_golden_file() {
    #[derive(Deserialize)]
    struct Input {
        dirs: Vec<String>,
        files: Vec<String>,
        symlinks: BTreeMap<String, String>,
        from: String,
        budget: usize,
    }
    for case in load::<Vec<Case<Input>>>("cgroup_walk") {
        let input = &case.input;
        let root = tempfile::tempdir().unwrap();
        mkdirs(root.path(), &input.dirs);
        for file in &input.files {
            fs::write(on_disk(root.path(), Path::new(file)), "").unwrap();
        }
        for (link, target) in &input.symlinks {
            symlink(
                on_disk(root.path(), Path::new(target)),
                on_disk(root.path(), Path::new(link)),
            )
            .unwrap();
        }
        let (found, truncated) = walk(root.path(), Path::new(&input.from), input.budget);
        let mut paths: Vec<_> = found.into_iter().map(|(_, path)| path).collect();
        paths.sort();
        case.check(&json!({ "paths": paths, "truncated": truncated }));
    }
}

#[test]
fn a_path_with_dot_dot_does_not_leave_the_mount() {
    let root = tempfile::tempdir().unwrap();
    mkdirs(root.path(), &["/a/b"]);
    for from in ["/a/../..", "/..", "a", "/a/"] {
        assert!(
            walk(root.path(), Path::new(from), 100).0.is_empty(),
            "{from}"
        );
    }
}

#[test]
fn a_hybrid_host_has_the_hierarchy_below_unified() {
    let base = tempfile::tempdir().unwrap();
    assert_eq!(mount(base.path()), base.path());
    mkdirs(base.path(), &["/unified"]);
    fs::write(base.path().join("unified/cgroup.controllers"), "").unwrap();
    assert_eq!(mount(base.path()), base.path().join("unified"));
    fs::write(base.path().join("cgroup.controllers"), "").unwrap();
    assert_eq!(mount(base.path()), base.path());
}

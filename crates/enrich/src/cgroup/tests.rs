use std::{collections::HashMap, path::Path};

use serde::Deserialize;
use serde_json::json;
use wafio_host_golden::{Case, load};

use super::*;

const ID: &str = "4f1c2a9b8e7d6c5b4a3928171615141312111009080706050403020100ffeedd";

#[test]
fn parse_matches_the_golden_file() {
    for case in load::<Vec<Case<String>>>("cgroup_parse") {
        case.check(&v2_path(case.input.as_bytes()).unwrap_or(Path::new("")));
    }
}

#[test]
fn identity_matches_the_golden_file() {
    #[derive(Deserialize)]
    struct Input {
        init_path: String,
        container_id: String,
        init_cgroup_id: u64,
    }
    for case in load::<Vec<Case<Input>>>("cgroup_identity") {
        let input = &case.input;
        let found = identity(
            Path::new(&input.init_path),
            &input.container_id,
            input.init_cgroup_id,
        );
        case.check(&json!({
            "root": found.root.unwrap_or_default(),
            "cgroup_ids": found.init.map(|id| vec![id]),
        }));
    }
}

#[test]
fn only_a_cgroup_named_after_the_container_is_its_root() {
    let pod = "/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod1234.slice";
    let short = &ID[..12];
    let cases = [
        (
            format!("/system.slice/docker-{ID}.scope/init.scope"),
            ID,
            Some(format!("/system.slice/docker-{ID}.scope")),
        ),
        (
            format!("/docker/{ID}/docker/aaaa"),
            ID,
            Some(format!("/docker/{ID}")),
        ),
        (
            format!("{pod}/cri-containerd-{ID}.scope"),
            ID,
            Some(format!("{pod}/cri-containerd-{ID}.scope")),
        ),
        ("/custom/runtime/ctr7".into(), ID, None),
        ("/system.slice".into(), ID, None),
        (
            format!("/system.slice/docker-{short}.scope/sub"),
            short,
            None,
        ),
        (format!("/docker//{ID}"), ID, None),
        (format!("/docker/{ID}/"), ID, None),
        ("system.slice/x".into(), ID, None),
        (String::new(), ID, None),
    ];
    for (path, id, root) in &cases {
        assert_eq!(
            container_root(Path::new(path), id),
            root.as_deref().map(Path::new),
            "{path}"
        );
    }
}

#[test]
fn the_deepest_root_owns_a_cgroup_by_whole_components() {
    let roots: HashMap<PathBuf, &str> = [
        ("/system.slice/docker-a.scope", "outer"),
        ("/system.slice/docker-a.scope/nested/ctr-b", "inner"),
    ]
    .map(|(root, name)| (root.into(), name))
    .into();
    for (path, name) in [
        ("/system.slice/docker-a.scope", Some("outer")),
        (
            "/system.slice/docker-a.scope/system.slice/cron",
            Some("outer"),
        ),
        (
            "/system.slice/docker-a.scope/nested/ctr-b/sub",
            Some("inner"),
        ),
        ("/system.slice/docker-a.scope-evil", None),
        ("/system.slice/docker-a.scopex/init.scope", None),
        ("/system.slice", None),
        ("/", None),
        ("", None),
    ] {
        assert_eq!(owner(Path::new(path), &roots).copied(), name, "{path}");
    }
}

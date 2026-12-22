use super::*;
use crate::testing::{Tree, mode, relink, uid};

const EXE: &str = "/opt/acme/agentd";

/// Init's root is `<base>/host`, and process 10 runs what [`Run::image`] points it at.
struct Run {
    tree: Tree,
    host: Host,
}

impl Run {
    fn new() -> Self {
        let tree = Tree::new();
        tree.file("host/opt/acme/agentd", 0o755);
        tree.file("host/opt/acme/other", 0o755);
        tree.link(tree.path("host"), "proc/1/root");
        tree.dir("proc/10", 0o755);
        let host = tree.host();
        let run = Self { tree, host };
        run.image("agentd");
        run
    }

    fn path(&self, name: &str) -> std::path::PathBuf {
        self.tree.path("host/opt/acme").join(name)
    }

    fn image(&self, name: &str) {
        relink(self.path(name), &self.tree.path("proc/10/exe"));
    }

    fn check(&self, link: &str) -> (Check, Option<String>) {
        let found = check(&self.host, &self.tree.path("proc/10"), link.as_ref(), None);
        (
            found.verdict,
            found.untrusted.map(|path| path.into_string().unwrap()),
        )
    }
}

fn yes() -> (Check, Option<String>) {
    (Check::Yes, None)
}

fn no(untrusted: Option<&str>) -> (Check, Option<String>) {
    (Check::No, untrusted.map(str::to_owned))
}

#[test]
fn a_file_or_directory_that_others_can_write_is_no_host_binary() {
    let mut run = Run::new();
    assert_eq!(run.check(EXE), yes());
    let image = check(&run.host, &run.tree.path("proc/10"), EXE.as_ref(), None).image;
    let file = FileInfo::of_path(&run.path("agentd")).unwrap();
    assert!(image.is_some_and(|image| image.same_file(&file)));

    for bits in [0o775, 0o757, 0o777] {
        mode(&run.path("agentd"), bits);
        assert_eq!(run.check(EXE), no(Some(EXE)), "file {bits:o}");
    }
    mode(&run.path("agentd"), 0o755);
    let directory = run.tree.path("host/opt/acme");
    for bits in [0o775, 0o757, 0o777] {
        mode(&directory, bits);
        assert_eq!(run.check(EXE), no(Some("/opt/acme")), "directory {bits:o}");
    }
    mode(&directory, 0o755);

    for trusted in [uid() + 1, 0] {
        run.host.trust.uid = trusted;
        if trusted != uid() {
            assert_eq!(run.check(EXE), no(Some(EXE)), "owner {trusted}");
        }
    }
}

#[test]
fn another_file_than_the_one_at_the_path_is_no_and_names_nothing() {
    let run = Run::new();
    run.image("other");
    // The file the account can write is not the one that runs.
    mode(&run.path("agentd"), 0o777);
    assert_eq!(run.check(EXE), no(None));
    assert_eq!(run.check("/opt/acme/missing"), no(None));
}

#[test]
fn no_running_image_is_unknown() {
    let run = Run::new();
    let found = check(&run.host, &run.tree.path("proc/11"), EXE.as_ref(), None);
    assert!(found.verdict == Check::Unknown && found.image.is_none());
}

#[test]
fn a_replaced_image_is_judged_by_itself_and_its_directory() {
    let mut run = Run::new();
    let deleted = format!("{EXE} (deleted)");
    run.image("other");
    assert_eq!(run.check(&deleted), yes());
    for bits in [0o775, 0o757, 0o777] {
        mode(&run.path("other"), bits);
        assert_eq!(run.check(&deleted), no(Some(&deleted)), "image {bits:o}");
    }
    mode(&run.path("other"), 0o755);
    mode(&run.tree.path("host/opt/acme"), 0o777);
    assert_eq!(run.check(&deleted), no(Some("/opt/acme")));
    mode(&run.tree.path("host/opt/acme"), 0o755);
    assert_eq!(run.check("/opt/missing/agentd (deleted)"), no(None));
    // Another filesystem than the directory: another file, whoever owns it.
    relink("/proc/self/status", &run.tree.path("proc/10/exe"));
    assert_eq!(run.check(&deleted), no(None));
    run.image("other");
    run.host.trust.uid = uid() + 1;
    assert_eq!(run.check(&deleted), no(Some(&deleted)));
}

#[test]
fn a_configured_path_is_judged_by_its_walk_alone() {
    let tree = Tree::new();
    let file = tree.file("agentd", 0o755);
    let other = tree.file("other", 0o755);
    let loose = tree.file("loose", 0o777);
    let host = tree.host();
    let info = |path: &std::path::Path| FileInfo::of_path(path);
    let walked = ExeWalk {
        lead: Some(file.clone().into()),
        file: info(&file),
        dir: info(&tree.base),
        ..ExeWalk::default()
    };
    let refused = ExeWalk {
        untrusted: Some("/svc".into()),
        ..ExeWalk::default()
    };
    let dir_refused = ExeWalk {
        dir_stop: Some("/svc".into()),
        ..ExeWalk::default()
    };
    let not_walked = ExeWalk::default();
    let link = file.to_str().unwrap().to_owned();
    let deleted = format!("{link} (deleted)");
    let judged = |running: &std::path::Path, link: &str, walk: &ExeWalk| {
        relink(running, &tree.path("proc/1/exe"));
        let found = check(&host, &tree.path("proc/1"), link.as_ref(), Some(walk));
        (
            found.verdict,
            found.untrusted.map(|path| path.into_string().unwrap()),
        )
    };
    assert_eq!(judged(&file, &link, &walked), yes());
    assert_eq!(judged(&other, &link, &walked), no(None));
    assert_eq!(judged(&file, &link, &refused), no(Some("/svc")));
    assert_eq!(judged(&file, &link, &not_walked), no(None));
    assert_eq!(judged(&other, &deleted, &walked), yes());
    assert_eq!(judged(&loose, &deleted, &walked), no(Some(&deleted)));
    assert_eq!(judged(&other, &deleted, &dir_refused), no(Some("/svc")));
    assert_eq!(judged(&other, &deleted, &not_walked), no(None));
    assert_eq!(
        judged("/proc/self/status".as_ref(), &deleted, &walked),
        no(None)
    );
}

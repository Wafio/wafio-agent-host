use std::{
    fs::{File, Permissions},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

use super::*;
use crate::testing::{Tree, mode, relink, uid, unlinked};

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

    fn path(&self, name: &str) -> PathBuf {
        self.tree.path("host/opt/acme").join(name)
    }

    fn image(&self, name: &str) {
        relink(self.path(name), &self.tree.path("proc/10/exe"));
    }

    fn check(&self, link: &str) -> (Check, Option<String>) {
        let dir = self.tree.path("proc/10");
        let found = check(&self.host, &dir, link.as_ref(), None, |_| false);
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
    let dir = run.tree.path("proc/10");
    let image = check(&run.host, &dir, EXE.as_ref(), None, |_| false).image;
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
    let dir = run.tree.path("proc/11");
    let found = check(&run.host, &dir, EXE.as_ref(), None, |_| false);
    assert!(found.verdict == Check::Unknown && found.image.is_none());
}

/// A file of the trusted user with no name left, on another filesystem than the trees.
fn gone_elsewhere() -> (File, PathBuf) {
    let file = tempfile::NamedTempFile::new_in("/dev/shm").unwrap();
    mode(file.path(), 0o755);
    unlinked(&file.into_temp_path().keep().unwrap())
}

#[test]
fn a_replaced_image_is_judged_by_itself_and_its_directory() {
    let mut run = Run::new();
    let deleted = format!("{EXE} (deleted)");
    // The mark alone is no proof: a mount can show any file under a name that ends in it.
    run.image("other");
    assert_eq!(run.check(&deleted), no(None));
    // A file with a name left counts once a refresh verified it, on the same terms as before.
    let dir = run.tree.path("proc/10");
    let seen = |host: &Host| check(host, &dir, deleted.as_ref(), None, |_| true).verdict;
    assert_eq!(seen(&run.host), Check::Yes);
    mode(&run.path("other"), 0o775);
    assert_eq!(seen(&run.host), Check::No);
    mode(&run.path("other"), 0o755);

    let (held, gone) = unlinked(&run.path("other"));
    relink(&gone, &run.tree.path("proc/10/exe"));
    assert_eq!(run.check(&deleted), yes());
    let set = |bits| held.set_permissions(Permissions::from_mode(bits)).unwrap();
    for bits in [0o775, 0o757, 0o777] {
        set(bits);
        assert_eq!(run.check(&deleted), no(Some(&deleted)), "image {bits:o}");
    }
    set(0o755);
    mode(&run.tree.path("host/opt/acme"), 0o777);
    assert_eq!(run.check(&deleted), no(Some("/opt/acme")));
    mode(&run.tree.path("host/opt/acme"), 0o755);
    assert_eq!(run.check("/opt/missing/agentd (deleted)"), no(None));
    run.host.trust.uid = uid() + 1;
    assert_eq!(run.check(&deleted), no(Some(&deleted)));
    run.host.trust.uid = uid();

    let (_held, elsewhere) = gone_elsewhere();
    relink(&elsewhere, &run.tree.path("proc/10/exe"));
    assert_eq!(
        run.check(&deleted),
        no(None),
        "another filesystem, another file"
    );
}

#[test]
fn a_configured_path_is_judged_by_its_walk_alone() {
    let tree = Tree::new();
    let file = tree.file("agentd", 0o755);
    let other = tree.file("other", 0o755);
    let loose = tree.file("loose", 0o777);
    let host = tree.host();
    let walked = ExeWalk {
        lead: Some(file.clone().into()),
        file: FileInfo::of_path(&file),
        dir: FileInfo::of_path(&tree.base),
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
    let judged = |running: &Path, link: &str, walk: &ExeWalk| {
        relink(running, &tree.path("proc/1/exe"));
        let dir = tree.path("proc/1");
        let found = check(&host, &dir, link.as_ref(), Some(walk), |_| false);
        (
            found.verdict,
            found.untrusted.map(|path| path.into_string().unwrap()),
        )
    };
    assert_eq!(judged(&file, &link, &walked), yes());
    assert_eq!(judged(&other, &link, &walked), no(None));
    assert_eq!(judged(&file, &link, &refused), no(Some("/svc")));
    assert_eq!(judged(&file, &link, &not_walked), no(None));
    assert_eq!(
        judged(&other, &deleted, &walked),
        no(None),
        "still has a name"
    );

    let (_other, other) = unlinked(&other);
    let (_loose, loose) = unlinked(&loose);
    assert_eq!(judged(&other, &deleted, &walked), yes());
    assert_eq!(judged(&loose, &deleted, &walked), no(Some(&deleted)));
    assert_eq!(judged(&other, &deleted, &dir_refused), no(Some("/svc")));
    assert_eq!(judged(&other, &deleted, &not_walked), no(None));
    let (_held, elsewhere) = gone_elsewhere();
    assert_eq!(judged(&elsewhere, &deleted, &walked), no(None));
}

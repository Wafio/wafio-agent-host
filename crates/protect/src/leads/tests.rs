use std::path::PathBuf;

use super::*;
use crate::{
    ProcessRef, ProtectedSet,
    identity::Check,
    images::kernel_images,
    scan::scan,
    testing::{Tree, settings},
};

fn roster(tree: &Tree, exe_paths: &[&str]) -> Roster {
    Roster::new(&settings(&[], exe_paths, true), &tree.host().exe_dirs)
}

/// What a scan finds: the protected ids and the paths it names as writable by others.
fn scanned(tree: &Tree, roster: &Roster, leads: &Leads) -> (Vec<u32>, Vec<PathBuf>) {
    let scan = scan(&tree.host(), roster, leads, 9999).unwrap();
    (
        scan.found.iter().map(|process| process.tgid).collect(),
        scan.untrusted.into_iter().map(PathBuf::from).collect(),
    )
}

fn guard(tree: &Tree, exe_paths: &[&str], pid: u32) -> Option<String> {
    let maps = wafio_host_bpf::fake::trace_maps().protect;
    let set = ProtectedSet::new(tree.host(), &settings(&[], exe_paths, true), maps, 9999);
    set.refresh_paths();
    set.protects(ProcessRef {
        pid,
        start_ns: 0,
        comm: "",
    })
    .map(|protection| protection.reason)
}

#[test]
fn a_process_is_protected_behind_a_link_of_the_configured_path() {
    for file_link in [false, true] {
        let tree = Tree::new();
        let old = tree.file("rel2/agentd", 0o755);
        tree.file("rel3/agentd", 0o755);
        let point = |release: &str| {
            if file_link {
                tree.link(tree.path(release).join("agentd"), "bin/agentd");
            } else {
                tree.link(release, "current");
            }
        };
        point("rel2");
        let configured = tree.text(if file_link {
            "bin/agentd"
        } else {
            "current/agentd"
        });
        let roster = roster(&tree, &[&configured]);
        tree.process(100, &old);

        assert_eq!(
            scanned(&tree, &roster, &Leads::default()).0,
            Vec::<u32>::new()
        );
        let leads = Leads::walk(&tree.host(), &roster);
        let found = scan(&tree.host(), &roster, &leads, 9999).unwrap().found;
        assert_eq!(found.len(), 1, "file link {file_link}");
        assert!(found[0].configured && found[0].tgid == 100);
        let reason = format!("protected executable {configured}");
        assert_eq!(guard(&tree, &[&configured], 100), Some(reason));

        // The link moves on and the process still runs the old release.
        point("rel3");
        let leads = Leads::walk(&tree.host(), &roster);
        assert_eq!(scanned(&tree, &roster, &leads).0, Vec::<u32>::new());
        assert_eq!(guard(&tree, &[&configured], 100), None);
    }
}

#[test]
fn a_replaced_binary_behind_a_link_keeps_its_lead() {
    let tree = Tree::new();
    let old = tree.file("rel/agentd", 0o755);
    tree.link("rel", "current");
    let configured = tree.text("current/agentd");
    let roster = roster(&tree, &[&configured]);
    std::fs::remove_file(&old).unwrap();
    let leads = Leads::walk(&tree.host(), &roster);
    let link = marked_deleted(old.as_os_str());
    assert_eq!(
        leads.configured_link(link),
        marked_deleted(configured.as_ref())
    );
    assert_eq!(
        leads.configured_link("/usr/bin/other".into()),
        "/usr/bin/other"
    );
}

#[test]
fn a_link_in_a_writable_directory_protects_nothing() {
    let tree = Tree::new();
    let real = tree.file("rel/agentd", 0o755);
    tree.dir("bin", 0o755);
    tree.link(&real, "bin/agentd");
    tree.dir("bin", 0o775);
    let configured = tree.text("bin/agentd");
    let roster = roster(&tree, &[&configured]);
    tree.process(100, &real);

    let leads = Leads::walk(&tree.host(), &roster);
    assert_eq!(
        scanned(&tree, &roster, &leads),
        (vec![], vec![tree.path("bin")])
    );
    assert_eq!(guard(&tree, &[&configured], 100), None);
    assert!(kernel_images(&tree.host(), &roster, &[]).is_empty());

    tree.dir("bin", 0o755);
    let leads = Leads::walk(&tree.host(), &roster);
    assert_eq!(scanned(&tree, &roster, &leads), (vec![100], vec![]));
    let found = scan(&tree.host(), &roster, &leads, 9999).unwrap().found;
    assert_eq!(kernel_images(&tree.host(), &roster, &found).len(), 1);
}

#[test]
fn a_writable_directory_far_above_protects_nothing() {
    let tree = Tree::new();
    let app = tree.file("svc/bin/app", 0o755);
    tree.dir("svc", 0o777);
    let configured = app.to_str().unwrap().to_owned();
    let roster = roster(&tree, &[&configured]);
    tree.process(100, &app);

    let leads = Leads::walk(&tree.host(), &roster);
    assert_eq!(
        scanned(&tree, &roster, &leads),
        (vec![], vec![tree.path("svc")])
    );
    assert_eq!(guard(&tree, &[&configured], 100), None);
    assert!(kernel_images(&tree.host(), &roster, &[]).is_empty());

    tree.dir("svc", 0o755);
    // A path that was not walked verifies nothing.
    assert_eq!(
        scanned(&tree, &roster, &Leads::default()).0,
        Vec::<u32>::new()
    );
    let leads = Leads::walk(&tree.host(), &roster);
    assert_eq!(scanned(&tree, &roster, &leads), (vec![100], vec![]));
    assert_eq!(
        leads
            .walk_of(&roster, app.as_os_str())
            .map(|walk| walk.file.is_some()),
        Some(true)
    );
}

#[test]
fn a_walk_gives_the_lead_the_file_and_the_directory_it_could_trust() {
    let tree = Tree::new();
    let target = tree.file("releases/v1/agentd", 0o755);
    tree.link(tree.path("releases/v1"), "current");
    tree.dir("loose", 0o755);
    tree.link(&target, "loose/agentd");
    tree.dir("loose", 0o775);
    let host = tree.host();
    let root = host.open_init_root().unwrap();
    let walked = |path: &str| walk_exe(&host, root.as_fd(), &tree.os(path));

    let through = walked("current/agentd");
    assert_eq!(through.lead, Some(tree.os("releases/v1/agentd")));
    assert!(through.file.is_some() && through.dir.is_some());

    let missing = walked("current/gone");
    assert_eq!(missing.lead, Some(tree.os("releases/v1/gone")));
    assert!(missing.file.is_none() && missing.dir.is_some());

    let loose_gone = walked("loose/gone");
    assert!(
        loose_gone.lead.is_none() && loose_gone.untrusted.is_none() && loose_gone.dir.is_none()
    );
    assert_eq!(loose_gone.dir_stop, Some(tree.os("loose")));

    let loose = walked("loose/agentd");
    assert!(loose.lead.is_none() && loose.file.is_none());
    assert_eq!(loose.untrusted, Some(tree.os("loose")));
}

#[test]
fn a_missing_path_behind_a_writable_directory_names_nothing() {
    let tree = Tree::new();
    tree.file("loose/inner/agentd", 0o755);
    tree.dir("loose", 0o775);
    for (path, named) in [
        ("loose/missing", false),
        ("loose/inner/missing", false),
        ("loose/inner/agentd", true),
    ] {
        let configured = tree.text(path);
        let leads = Leads::walk(&tree.host(), &roster(&tree, &[&configured]));
        let expected: Vec<OsString> = named.then(|| tree.os("loose")).into_iter().collect();
        assert_eq!(
            leads.untrusted.into_iter().collect::<Vec<_>>(),
            expected,
            "{path}"
        );
    }
}

#[test]
fn a_link_to_a_shell_or_an_interpreter_is_risky() {
    let tree = Tree::new();
    for file in [
        "usr/bin/busybox",
        "usr/bin/python3.12",
        "usr/bin/perl5.36",
        "opt/app/server",
    ] {
        tree.file(file, 0o755);
    }
    for (target, link) in [
        ("../../usr/bin/busybox", "usr/bin/tool"),
        ("python3.12", "usr/bin/runner"),
        ("perl5.36", "usr/bin/perl"),
        ("../../opt/app/server", "usr/bin/daemon"),
    ] {
        tree.link(target, link);
    }
    tree.dir("loose", 0o755);
    tree.link(tree.path("usr/bin/busybox"), "loose/app");
    tree.dir("loose", 0o777);
    let paths = [
        "usr/bin/tool",
        "usr/bin/runner",
        "usr/bin/perl",
        "usr/bin/daemon",
        "loose/app",
    ]
    .map(|path| tree.text(path));
    let paths: Vec<&str> = paths.iter().map(String::as_str).collect();
    let roster = roster(&tree, &paths);
    let text = |path: &str| tree.text(path);

    assert_eq!(roster.risky(&Leads::default()), [text("usr/bin/perl")]);
    let leads = Leads::walk(&tree.host(), &roster);
    assert_eq!(
        roster.risky(&leads),
        [
            text("usr/bin/perl"),
            format!("{}->{}", text("usr/bin/runner"), text("usr/bin/python3.12")),
            format!("{}->{}", text("usr/bin/tool"), text("usr/bin/busybox")),
        ]
    );
}

#[test]
fn the_identity_of_a_process_takes_the_configured_path() {
    let tree = Tree::new();
    let real = tree.file("rel/agentd", 0o755);
    tree.link("rel", "current");
    let roster = roster(&tree, &[&tree.text("current/agentd")]);
    tree.process(100, &real);
    let leads = Leads::walk(&tree.host(), &roster);
    let identity = crate::identity::read(&tree.host(), &roster, &leads, 100);
    assert_eq!(identity.exe, Some(tree.os("current/agentd")));
    assert_eq!(identity.host_exe, Check::Yes);
}

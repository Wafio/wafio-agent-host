use super::*;
use crate::test_support::FakeDirs;

fn dirs(cwd: Option<&str>, fds: &[(u32, &str)]) -> FakeDirs {
    FakeDirs {
        cwd: cwd.map(str::to_owned),
        fds: fds
            .iter()
            .map(|&(fd, target)| (fd, target.to_owned()))
            .collect(),
    }
}

/// The process of [`event`], whose working directory is known.
fn running() -> FakeDirs {
    dirs(Some("/expected/cwd"), &[])
}

fn event(kind: u32, filename: &str, args: &str) -> TraceEvent {
    TraceEvent {
        kind,
        pid: 4242,
        filename: filename.into(),
        args: args.into(),
        ..TraceEvent::default()
    }
}

fn resolved(mut event: TraceEvent, dirfd: u32, dirs: &FakeDirs) -> TraceEvent {
    let dirfds = Dirfds::of(event.kind, dirfd, AT_FDCWD, false);
    let origin = Origin {
        dirfds,
        ..Origin::default()
    };
    resolve(&mut event, &origin, dirs);
    event
}

fn renamed(old: (u32, &str), new: (u32, &str), both: bool) -> TraceEvent {
    let mut event = event(EventKind::RENAME, old.1, new.1);
    let fake = dirs(
        Some("/expected/cwd"),
        &[(5, "/etc"), (6, "/tmp"), (7, "socket:[1]")],
    );
    let origin = Origin {
        dirfds: Dirfds::of(EventKind::RENAME, old.0, new.0, both),
        ..Origin::default()
    };
    resolve(&mut event, &origin, &fake);
    event
}

#[test]
fn a_relative_path_is_joined_with_the_working_directory() {
    let open = resolved(
        event(EventKind::OPENAT, "./shadow", ""),
        AT_FDCWD,
        &running(),
    );
    assert_eq!(
        (&*open.filename, &*open.cwd),
        ("/expected/cwd/shadow", "/expected/cwd")
    );
    assert!(!open.path_unresolved);
    let absolute = resolved(
        event(EventKind::OPENAT, "/etc/passwd", ""),
        AT_FDCWD,
        &running(),
    );
    assert_eq!((&*absolute.filename, &*absolute.cwd), ("/etc/passwd", ""));
}

#[test]
fn a_path_stays_relative_and_marked_when_the_process_is_gone_or_its_directory_is_deleted() {
    for cwd in [None, Some("/srv (deleted)"), Some("(unreachable)/srv")] {
        let gone = dirs(cwd, &[]);
        let open = resolved(event(EventKind::OPENAT, "shadow", ""), AT_FDCWD, &gone);
        assert_eq!((&*open.filename, &*open.cwd), ("shadow", ""), "{cwd:?}");
        assert!(open.path_unresolved, "{cwd:?}");
    }
}

#[test]
fn an_exec_keeps_its_name_and_other_events_are_not_resolved() {
    let exec = resolved(event(EventKind::EXECVE, "relative-bin", ""), 0, &running());
    assert_eq!(
        (&*exec.filename, &*exec.cwd, exec.path_unresolved),
        ("relative-bin", "/expected/cwd", false)
    );
    let exec = resolved(
        event(EventKind::EXECVE, "/usr//bin/./id", "/a//b"),
        0,
        &running(),
    );
    assert_eq!((&*exec.filename, &*exec.args), ("/usr/bin/id", "/a//b"));
    let mount = resolved(event(EventKind::MOUNT, "dev//x", ""), 0, &running());
    assert_eq!(&*mount.filename, "dev//x");
}

#[test]
fn a_descriptor_relative_path_uses_that_directory_never_the_working_one() {
    let etc = dirs(Some("/expected/cwd"), &[(3, "/etc")]);
    let open = resolved(event(EventKind::OPENAT, "shadow", ""), 3, &etc);
    assert_eq!((&*open.filename, &*open.cwd), ("/etc/shadow", "/etc"));
    assert_eq!(
        (open.severity, open.path_unresolved),
        (Severity::High, false)
    );

    for target in ["socket:[4711]", "anon_inode:[eventfd]", "/etc (deleted)"] {
        let odd = dirs(Some("/expected/cwd"), &[(3, target)]);
        let open = resolved(event(EventKind::OPENAT, "shadow", ""), 3, &odd);
        assert_eq!((&*open.filename, &*open.cwd), ("shadow", ""), "{target}");
        assert_eq!(
            (open.severity, open.path_unresolved),
            (Severity::Medium, true),
            "{target}"
        );
    }
    for kind in [EventKind::UNLINK, EventKind::CHMOD] {
        let closed = resolved(event(kind, "shadow", ""), 3, &running());
        assert_eq!(
            (&*closed.filename, closed.path_unresolved),
            ("shadow", true)
        );
    }
    let notes = resolved(event(EventKind::OPENAT, "notes.txt", ""), 3, &running());
    assert_eq!(notes.severity, Severity::Info);
}

/// The hook of `fchownat` does not record its descriptor, so the working directory is all there is.
#[test]
fn a_chown_is_joined_with_the_working_directory() {
    let chown = resolved(event(EventKind::CHOWN, "x", ""), 3, &running());
    assert_eq!(&*chown.filename, "/expected/cwd/x");
}

#[test]
fn a_rename_resolves_each_name_against_its_own_descriptor() {
    let both = renamed((5, "shadow"), (6, "loot"), true);
    assert_eq!(
        (&*both.filename, &*both.args, both.path_unresolved),
        ("/etc/shadow", "/tmp/loot", false)
    );
    let mixed = renamed((5, "shadow"), (AT_FDCWD, "loot"), true);
    assert_eq!(
        (&*mixed.filename, &*mixed.args),
        ("/etc/shadow", "/expected/cwd/loot")
    );
    let socket = renamed((AT_FDCWD, "a"), (7, "b"), true);
    assert_eq!(
        (&*socket.filename, &*socket.args, socket.path_unresolved),
        ("/expected/cwd/a", "b", true)
    );
    // An object that records no descriptors: both names are relative to the working directory.
    let old = renamed((5, "./a"), (6, "b"), false);
    assert_eq!(
        (&*old.filename, &*old.args),
        ("/expected/cwd/a", "/expected/cwd/b")
    );
}

#[test]
fn another_spelling_of_a_sensitive_path_gets_its_grade() {
    use Severity::{High, Info, Medium};
    let cases = [
        ("/etc//shadow", 0, "/etc/shadow", High),
        ("/etc/./shadow", 0, "/etc/shadow", High),
        ("//etc/shadow", 0, "/etc/shadow", High),
        ("/tmp/../etc/shadow", 0, "/etc/shadow", High),
        ("/../etc/shadow/", 0, "/etc/shadow", High),
        ("/etc//passwd", 0, "/etc/passwd", Info),
        ("/etc//passwd", 1, "/etc/passwd", High),
        ("/etc//passwd", 0o1000, "/etc/passwd", High),
        ("/etc//sudoers.d/admin", 2, "/etc/sudoers.d/admin", High),
        ("/etc//sudoers.bak", 1, "/etc/sudoers.bak", Info),
        (
            "//proc/sys/kernel/core_pattern",
            1,
            "/proc/sys/kernel/core_pattern",
            Medium,
        ),
        ("/srv//app/log", 1, "/srv/app/log", Info),
    ];
    for (raw, flags, want, grade) in cases {
        let mut open = event(EventKind::OPENAT, raw, "");
        open.flags = flags;
        let open = resolved(open, AT_FDCWD, &running());
        assert_eq!(
            (&*open.filename, open.severity),
            (want, grade),
            "{raw} {flags:o}"
        );
    }
}

#[test]
fn a_resolved_relative_path_is_graded_and_a_sensitive_name_stays_at_least_medium() {
    use Severity::{High, Info, Medium};
    let etc = dirs(Some("/etc"), &[]);
    assert_eq!(
        resolved(event(EventKind::OPENAT, "shadow", ""), AT_FDCWD, &etc).severity,
        High
    );
    let tmp = dirs(Some("/tmp"), &[]);
    let cases = [
        ("shadow", 0, Medium),
        ("./gshadow", 0, Medium),
        ("passwd", 0, Info),
        ("passwd", 1, Medium),
        ("notes", 1, Info),
    ];
    for (raw, flags, grade) in cases {
        let mut open = event(EventKind::OPENAT, raw, "");
        open.flags = flags;
        assert_eq!(
            resolved(open, AT_FDCWD, &tmp).severity,
            grade,
            "{raw} {flags}"
        );
    }
}

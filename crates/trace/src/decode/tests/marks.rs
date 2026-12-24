//! What the marks of a record add to its event.

use proptest::prelude::*;
use wafio_host_bpf::abi::{
    CALL_CHOWN, CALL_FCHMOD, CALL_FCHOWN, CALL_PIDFD, CALL_SYMLINK, CALL_URING, DIRECTORY_NAME,
    DIRECTORY_SECOND_HALF, EVENT_ARGS_CUT, EVENT_ARGS_UNREADABLE, EVENT_CALL_SHIFT,
    EVENT_DIRECTORY, EVENT_DIRFDS, EVENT_NAMELESS, EVENT_NO_HOST_RIGHT, EVENT_OPEN_RESULT,
    EVENT_PATH_CUT, EVENT_PATH_LATE, PATH_TAIL, PATH_TAIL_OFFSET,
};

use super::*;

const AT_FDCWD: u32 = 0xFFFF_FF9C;
const CALL: u32 = EVENT_CALL_SHIFT;

fn observed_in(record: &Record, dirs: FakeDirs) -> Observed {
    let decoder = Decoder::new(0, "boot".into(), Box::new(dirs));
    decoder.decode(record.bytes()).expect("a whole record")
}

fn observed(record: &Record) -> Observed {
    observed_in(record, running())
}

fn running() -> FakeDirs {
    FakeDirs {
        cwd: Some("/expected/cwd".into()),
        ..FakeDirs::default()
    }
}

/// A directory as the kernel writes it: the deepest name first, an empty one for a mount point.
fn put_dir(args: &mut [u8], first: usize, names: &[&str]) {
    for (slot, name) in (first..).zip(names) {
        let at = slot * DIRECTORY_NAME;
        args[at..at + name.len()].copy_from_slice(name.as_bytes());
    }
}

/// The two ends of a long path as the kernel writes them.
fn put_long(record: &mut Record, path: &str) {
    let mut args = [0; 904];
    let length = u32::try_from(path.len()).expect("a short path");
    args[PATH_TAIL_OFFSET..][..4].copy_from_slice(&length.to_le_bytes());
    let tail = &path.as_bytes()[path.len().saturating_sub(PATH_TAIL - 1)..];
    args[PATH_TAIL_OFFSET + 8..][..tail.len()].copy_from_slice(tail);
    record.filename(&path.as_bytes()[..path.len().min(255)]);
    record.args(&args).proc_flags(EVENT_PATH_CUT);
}

#[test]
fn the_recorded_directory_names_relative_paths() {
    let mut args = [0; 904];
    put_dir(&mut args, 0, &["sub", "", "app", "srv"]);
    let mut open = Record::new(EventKind::OPENAT);
    open.detail(AT_FDCWD)
        .filename(b"../conf/app.ini")
        .args(&args)
        .proc_flags(EVENT_DIRECTORY);
    let open = observed(&open).event;
    assert_eq!(
        (&*open.filename, &*open.cwd, &*open.args),
        ("/srv/app/conf/app.ini", "/srv/app/sub", "")
    );

    let mut args = [0; 904];
    args[..3].copy_from_slice(b"new");
    put_dir(&mut args, DIRECTORY_SECOND_HALF, &["srv"]);
    let mut rename = Record::new(EventKind::RENAME);
    rename
        .detail(AT_FDCWD)
        .aux(AT_FDCWD)
        .filename(b"old")
        .args(&args)
        .proc_flags(EVENT_DIRFDS | EVENT_DIRECTORY);
    let rename = observed(&rename).event;
    assert_eq!((&*rename.filename, &*rename.args), ("/srv/old", "/srv/new"));

    // The text of a symlink starts from the link.
    let mut args = [0; 904];
    args[0] = b'l';
    put_dir(&mut args, DIRECTORY_SECOND_HALF, &["tmp"]);
    let mut link = Record::new(EventKind::RENAME);
    link.detail(AT_FDCWD)
        .aux(5)
        .filename(b"../etc/passwd")
        .args(&args)
        .proc_flags(EVENT_DIRFDS | EVENT_DIRECTORY | CALL_SYMLINK << CALL);
    let link = observed(&link).event;
    assert_eq!(
        (&*link.filename, &*link.args, &*link.description),
        ("/etc/passwd", "/tmp/l", "Symlink: l leads to ../etc/passwd")
    );

    let mut args = [0; 904];
    put_dir(&mut args, 0, &["tool", "bin"]);
    let mut chmod = Record::new(EventKind::CHMOD);
    chmod
        .flags(0o4755)
        .args(&args)
        .proc_flags(EVENT_DIRECTORY | CALL_FCHMOD << CALL);
    let chmod = observed(&chmod).event;
    assert_eq!(
        (&*chmod.filename, &*chmod.description),
        (
            "/bin/tool",
            "Changed permissions of /bin/tool to 4755 [fchmod]"
        )
    );
}

#[test]
fn a_call_on_a_descriptor_takes_the_file_from_proc_or_says_it_cannot() {
    let held = || FakeDirs {
        fds: [(5, "/srv/a/deep/tool".to_owned())].into(),
        ..FakeDirs::default()
    };
    let mut chmod = Record::new(EventKind::CHMOD);
    chmod.detail(5).proc_flags(CALL_FCHMOD << CALL);
    let mut chown = Record::new(EventKind::CHOWN);
    chown.aux(5).proc_flags(CALL_FCHOWN << CALL);
    for record in [chmod, chown] {
        let found = observed_in(&record, held()).event;
        assert_eq!(
            (&*found.filename, found.path_unresolved),
            ("/srv/a/deep/tool", false)
        );
        let gone = observed_in(&record, FakeDirs::default()).event;
        assert_eq!((&*gone.filename, gone.path_unresolved), ("", true));
    }
}

#[test]
fn a_long_path_keeps_its_end_and_says_when_a_part_is_missing() {
    let whole = format!("/tmp/{}shadow", "d/".repeat(150));
    let mut record = Record::new(EventKind::UNLINK);
    put_long(&mut record, &whole);
    let event = observed(&record).event;
    assert_eq!((&*event.filename, event.path_unresolved), (&*whole, false));
    assert_eq!(&*event.description, format!("Deleted: {whole}"));

    let exact = format!("/{}", "e".repeat(254));
    let mut record = Record::new(EventKind::UNLINK);
    put_long(&mut record, &exact);
    let event = observed(&record).event;
    assert_eq!((&*event.filename, event.path_unresolved), (&*exact, false));

    let gap = format!("/tmp/{}shadow", "d/".repeat(400));
    let mut record = Record::new(EventKind::UNLINK);
    put_long(&mut record, &gap);
    let observed_gap = observed(&record);
    let event = observed_gap.event;
    assert!(event.filename.starts_with("/tmp/d/") && event.filename.ends_with("/shadow"));
    assert!(event.filename.contains("/[...]/") && event.path_unresolved);
    assert!(
        event
            .description
            .ends_with("[path of 811 bytes, the middle is missing]"),
        "{}",
        event.description
    );
    // Stored policies see the path as it read before its end was kept.
    let StandardView::Changed(then) = observed_gap.standard else {
        panic!("a view of its own");
    };
    assert!(!then.filename.contains("[...]") && !then.filename.ends_with("shadow"));
    assert_eq!(then.description, event.description);

    let mut record = Record::new(EventKind::UNLINK);
    record
        .filename(&gap.as_bytes()[..255])
        .proc_flags(EVENT_PATH_CUT);
    let event = observed(&record).event;
    assert!(event.path_unresolved);
    assert!(
        event
            .description
            .ends_with("[the end of the path is missing]")
    );
}

#[test]
fn a_record_says_what_could_not_be_read() {
    let cases = [
        (
            EventKind::CONNECT,
            EVENT_ARGS_UNREADABLE,
            "[address unreadable]",
        ),
        (
            EventKind::EXECVE,
            EVENT_ARGS_UNREADABLE,
            "[arguments unreadable]",
        ),
        (EventKind::EXECVE, EVENT_PATH_LATE, "[path unreadable]"),
        (EventKind::UNLINK, EVENT_PATH_LATE, "[path unreadable]"),
        (EventKind::RENAME, EVENT_ARGS_CUT, "[new path cut]"),
        (
            EventKind::OPENAT,
            EVENT_NAMELESS,
            "[the path of the file is not known]",
        ),
    ];
    for (kind, flags, says) in cases {
        let mut record = Record::new(kind);
        record.proc_flags(flags);
        let observed = observed(&record);
        assert!(
            observed.event.description.ends_with(says),
            "{kind}: {}",
            observed.event.description
        );
        let unread = flags & (EVENT_ARGS_UNREADABLE | EVENT_PATH_LATE) != 0;
        assert_eq!(observed.event.args_unreadable, unread, "{kind} {flags}");
    }
}

#[test]
fn a_call_its_kind_does_not_name_is_named_and_hidden_from_stored_policies() {
    let mut record = Record::new(EventKind::CHOWN);
    record.filename(b"/f").proc_flags(CALL_CHOWN << CALL);
    let chown = observed(&record);
    assert!(chown.event.description.ends_with(" [chown]"));
    assert_eq!((chown.marks.call, chown.standard()), (CALL_CHOWN, None));

    record
        .kind(EventKind::UNLINK)
        .proc_flags(CALL_URING << CALL | EVENT_NO_HOST_RIGHT);
    let unlink = observed(&record);
    assert!(unlink.event.description.ends_with(" [io_uring]"));
    assert!(unlink.marks.no_host_right);

    let mut record = Record::new(EventKind::KILL);
    record.detail(9).flags(3).proc_flags(CALL_PIDFD << CALL);
    assert_eq!(
        &*observed(&record).event.description,
        "Sent signal 9 through pidfd 3"
    );
}

#[test]
fn mprotect_says_its_length_and_address() {
    let mut args = [0; 904];
    args[..8].copy_from_slice(&0x7f3a_5c00_0000_u64.to_le_bytes());
    args[8..16].copy_from_slice(&8192_u64.to_le_bytes());
    let mut record = Record::new(EventKind::MPROTECT);
    record.args(&args);
    assert_eq!(
        &*observed(&record).event.args,
        "8192 bytes at 0x7f3a5c000000"
    );
}

#[test]
fn an_open_says_the_file_it_reached_and_when_it_returned() {
    let mut record = Record::new(EventKind::OPENAT);
    record
        .filename(b"/tmp/link")
        .address(&77_u64.to_le_bytes())
        .proc_flags(EVENT_OPEN_RESULT)
        .behind(b"/etc/shadow");
    let open = observed(&record);
    assert_eq!(
        &*open.event.description,
        "Opened /tmp/link (read) [reached /etc/shadow]"
    );
    assert_eq!(
        (&*open.marks.reached, open.marks.returned_ns),
        ("/etc/shadow", 77)
    );
    assert_eq!(open.judged_at(), 77);

    let long = format!("/{}", "a".repeat(300));
    let mut record = Record::new(EventKind::OPENAT);
    put_long(&mut record, &long);
    record.behind(&long.as_bytes()[..255]);
    let open = observed(&record);
    assert!(!open.event.description.contains("[reached "));
}

#[test]
fn stored_policies_see_a_late_path_and_a_chown_by_descriptor_as_they_read_before() {
    let mut record = Record::new(EventKind::UNLINK);
    record.filename(b"/etc/shadow").proc_flags(EVENT_PATH_LATE);
    let late = observed(&record);
    assert_eq!(&*late.event.filename, "/etc/shadow");
    assert_eq!(late.standard().map(|then| &*then.filename), Some(""));

    let mut record = Record::new(EventKind::CHOWN);
    record.aux(5).filename(b"shadow").proc_flags(EVENT_DIRFDS);
    let dirs = FakeDirs {
        fds: [(5, "/etc".to_owned())].into(),
        ..running()
    };
    let chown = observed_in(&record, dirs);
    assert_eq!(&*chown.event.filename, "/etc/shadow");
    assert_eq!(
        chown.standard().map(|then| &*then.filename),
        Some("/expected/cwd/shadow")
    );
}

proptest! {
    /// Whatever the ring holds, decoding answers.
    #[test]
    fn no_record_makes_the_decoder_panic(
        mut record in proptest::collection::vec(any::<u8>(), 0..1800),
        kind in 0_u32..34,
        flags in any::<u32>(),
    ) {
        if let Some(field) = record.get_mut(offset_of!(WafioEvent, event_type)..).and_then(|rest| rest.get_mut(..4)) {
            field.copy_from_slice(&kind.to_ne_bytes());
        }
        if let Some(field) = record.get_mut(offset_of!(WafioEvent, proc_flags)..).and_then(|rest| rest.get_mut(..4)) {
            field.copy_from_slice(&flags.to_ne_bytes());
        }
        let decoder = Decoder::new(0, "boot".into(), Box::new(running()));
        prop_assert_eq!(decoder.decode(&record).is_ok(), record.len() >= SHORTEST);
    }
}

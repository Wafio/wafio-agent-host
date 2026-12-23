//! Which of the record locations is read and written.

use std::{
    cell::RefCell,
    fs, io,
    os::unix::fs::{PermissionsExt, chown, symlink},
    path::{Path, PathBuf},
    sync::Once,
};

use rustix::{
    fs::{CWD, FileType, Mode, mknodat},
    process::{getegid, getgroups},
};

use super::{paths, record::put};
use crate::{LastGood, record::Record};

const RECORD: &[u8] =
    br#"{"version":1,"generation":1,"saved_at":"2025-01-02T03:04:05Z","ebpf_state":{}}"#;

fn record(generation: i64) -> String {
    let record = String::from_utf8_lossy(RECORD);
    record.replace(
        r#""generation":1"#,
        &format!(r#""generation":{generation}"#),
    )
}

fn chmod(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

/// The location a restore would take, and how many were refused.
fn loaded(dir: &Path) -> (Option<PathBuf>, usize) {
    let (found, errors) = LastGood::new(paths(dir)).load();
    (found.map(|(_, path)| path), errors.len())
}

#[test]
fn the_shared_location_is_used_only_without_an_own_directory() {
    let dir = tempfile::tempdir().unwrap();
    let paths = paths(dir.path());
    let shared = paths.shared.clone().unwrap();
    put(&shared, &record(99));
    put(&paths.state, &record(1));
    assert_eq!(loaded(dir.path()), (Some(paths.state.clone()), 0));
    // A refused own record does not lead to the shared one.
    chmod(&paths.state, 0o644);
    assert_eq!(loaded(dir.path()), (None, 1));

    fs::remove_dir_all(paths.state.parent().unwrap()).unwrap();
    assert_eq!(loaded(dir.path()), (Some(shared.clone()), 0));
    fs::create_dir(paths.fallback.unwrap().parent().unwrap()).unwrap();
    assert_eq!(loaded(dir.path()), (None, 0));
}

#[test]
fn a_refused_record_is_reported_beside_a_usable_one() {
    let dir = tempfile::tempdir().unwrap();
    let paths = paths(dir.path());
    let fallback = paths.fallback.unwrap();
    put(&paths.state, &record(9));
    put(&fallback, &record(1));
    chmod(&paths.state, 0o644);
    assert_eq!(loaded(dir.path()), (Some(fallback), 1));
}

#[test]
fn a_record_not_private_to_the_agent_is_skipped() {
    let other_group = getgroups()
        .unwrap()
        .into_iter()
        .find(|&group| group != getegid());
    for case in [
        "readable by others",
        "link",
        "fifo",
        "other group",
        "others",
    ] {
        let dir = tempfile::tempdir().unwrap();
        let file = paths(dir.path()).state;
        let directory = file.parent().unwrap();
        put(&file, &record(1));
        match case {
            "readable by others" => chmod(&file, 0o640),
            "link" => {
                let target = dir.path().join("elsewhere/record.json");
                put(&target, &record(1));
                fs::remove_file(&file).unwrap();
                symlink(target, &file).unwrap();
            }
            "fifo" => {
                fs::remove_file(&file).unwrap();
                let mode = Mode::RUSR | Mode::WUSR;
                mknodat(CWD, &file, FileType::Fifo, mode, 0).unwrap();
            }
            "other group" => {
                let Some(group) = other_group else { continue };
                // Only root, or a member of the group, can hand the directory over.
                if chown(directory, None, Some(group.as_raw())).is_err() {
                    continue;
                }
                chmod(directory, 0o770);
            }
            _ => chmod(directory, 0o702),
        }
        assert_eq!(loaded(dir.path()), (None, 1), "{case}");
    }
}

#[test]
fn the_agents_own_group_may_write_the_directory() {
    let dir = tempfile::tempdir().unwrap();
    let file = paths(dir.path()).state;
    put(&file, &record(1));
    let directory = file.parent().unwrap();
    chown(directory, None, Some(getegid().as_raw())).unwrap();
    chmod(directory, 0o770);
    assert_eq!(loaded(dir.path()), (Some(file), 0));
}

thread_local! {
    static LOGGED: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

struct ThreadLog;

impl io::Write for ThreadLog {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        LOGGED.with_borrow_mut(|logged| logged.extend_from_slice(bytes));
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// How often this thread has logged `part`.
fn logged(part: &str) -> usize {
    LOGGED.with_borrow(|logged| String::from_utf8_lossy(logged).matches(part).count())
}

#[test]
fn a_failing_save_is_logged_when_it_starts() {
    static INSTALL: Once = Once::new();
    // One subscriber for the whole run: one per thread loses lines when tests run side by side.
    INSTALL.call_once(|| {
        let subscriber = tracing_subscriber::fmt().with_writer(|| ThreadLog).finish();
        tracing::subscriber::set_global_default(subscriber).expect("no other subscriber");
    });
    let dir = tempfile::tempdir().unwrap();
    let paths = paths(dir.path());
    let state_dir = paths.state.parent().unwrap().to_owned();
    let last_good = LastGood::new(paths);
    let record = Record::parse(RECORD).unwrap();
    let save = |writable: bool| {
        let _ = fs::remove_file(&state_dir);
        let _ = fs::remove_dir_all(&state_dir);
        if !writable {
            fs::write(&state_dir, "not a directory").unwrap();
        }
        last_good.save(&record);
    };
    save(false);
    save(false);
    assert_eq!(logged("saved to "), 1);
    save(true);
    save(false);
    assert_eq!(logged("saved to "), 2);
}

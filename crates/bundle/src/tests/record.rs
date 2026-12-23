use std::{
    fs,
    io::{self, Write},
    net::SocketAddr,
    os::unix::fs::{MetadataExt, PermissionsExt, symlink},
    path::Path,
    sync::Arc,
};

use serde::Deserialize;
use serde_json::{Value, json};
use wafio_host_golden::{Case, load};

use super::{agent, fake::Host, paths};
use crate::{
    LastGood, LastGoodPaths,
    last_good::{MAX_RECORD, replace_file},
};

/// Writes a state file as the agent leaves it.
pub(super) fn put(path: &Path, content: &str) {
    let directory = path.parent().unwrap();
    fs::create_dir_all(directory).unwrap();
    fs::set_permissions(directory, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(path, content).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

fn record(generation: i64, saved_at: &str, state: &str) -> String {
    format!(
        r#"{{"version":1,"generation":{generation},"saved_at":"{saved_at}","ebpf_state":{state}}}"#
    )
}

#[derive(Deserialize)]
struct SaveInput {
    generation: i64,
    ebpf_state: String,
    pinned_endpoints: Option<Vec<SocketAddr>>,
    #[serde(default)]
    first_location_unwritable: bool,
    later_endpoints: Option<Vec<SocketAddr>>,
    #[serde(default)]
    update_endpoints: bool,
}

fn written(dir: &Path) -> Vec<Value> {
    let paths = paths(dir);
    let locations = [("first", paths.state), ("second", paths.fallback.unwrap())];
    locations
        .iter()
        .filter_map(|(location, path)| {
            let content = fs::read_to_string(path).ok()?;
            let directory = path.parent().unwrap();
            assert_eq!(
                fs::read_dir(directory).unwrap().count(),
                1,
                "a temporary file stayed"
            );
            let mode = |path: &Path| fs::metadata(path).unwrap().mode() & 0o777;
            Some(json!({
                "location": location,
                "content": content,
                "file_mode": mode(path),
                "dir_mode": mode(directory),
            }))
        })
        .collect()
}

#[test]
fn golden_last_good_write() {
    for case in load::<Vec<Case<SaveInput>>>("last_good_write") {
        let input = &case.input;
        let dir = tempfile::tempdir().unwrap();
        if input.first_location_unwritable {
            fs::write(dir.path().join("first"), "not a directory").unwrap();
        }
        let bundles = agent(&Arc::new(Host::new()), dir.path());
        if let Some(pinned) = &input.pinned_endpoints {
            bundles.save_control_plane(pinned);
        }
        let body = format!(r#"{{"ebpf_state":{}}}"#, input.ebpf_state);
        bundles.apply(input.generation, body.as_bytes()).unwrap();
        if input.update_endpoints {
            bundles.save_control_plane(input.later_endpoints.as_deref().unwrap_or_default());
        }
        case.check(&written(dir.path()));
    }
}

#[derive(Deserialize)]
struct LoadInput {
    first: Option<String>,
    second: Option<String>,
    #[serde(default)]
    first_parent_is_a_file: bool,
}

fn loaded(dir: &Path) -> Value {
    let mut result = json!({
        "location": "", "generation": 0, "saved_at": "", "endpoints": null, "ebpf_state": "", "error": "",
    });
    // The golden file names what stopped a restore, not what was skipped beside a usable record.
    match LastGood::new(paths(dir)).load() {
        (None, errors) if errors.is_empty() => {}
        (Some((record, path)), _) => {
            let location = path.parent().unwrap().file_name().unwrap();
            result["location"] = json!(location.to_str());
            result["generation"] = json!(record.generation);
            result["saved_at"] = json!(record.saved_at);
            result["endpoints"] = json!(record.endpoints());
            result["ebpf_state"] = json!(record.state.get());
        }
        (None, errors) => {
            let errors: Vec<String> = errors.iter().map(ToString::to_string).collect();
            let text = errors.join("\n");
            result["error"] = json!(text.replace(dir.to_str().unwrap(), "$DIR"));
        }
    }
    result
}

#[test]
fn golden_last_good_load() {
    for case in load::<Vec<Case<LoadInput>>>("last_good_load") {
        let input = &case.input;
        let dir = tempfile::tempdir().unwrap();
        let paths = paths(dir.path());
        let files = [
            (paths.state, &input.first),
            (paths.fallback.unwrap(), &input.second),
        ];
        for (path, content) in &files {
            if let Some(content) = content {
                put(path, content);
            }
        }
        if input.first_parent_is_a_file {
            fs::write(dir.path().join("first"), "not a directory").unwrap();
        }
        case.check(&loaded(dir.path()));
    }
}

#[test]
fn a_record_without_a_state_object_never_wins() {
    let dir = tempfile::tempdir().unwrap();
    let paths = paths(dir.path());
    put(&paths.state, &record(2, "2025-01-02T03:04:05Z", "{}"));
    for state in ["null", "[]", "7", r#""x""#] {
        put(
            paths.fallback.as_ref().unwrap(),
            &record(9, "2025-01-02T03:04:06Z", state),
        );
        assert_eq!(loaded(dir.path())["generation"], 2, "{state}");
    }
}

#[test]
fn a_file_another_user_could_have_written_is_not_restored() {
    let dir = tempfile::tempdir().unwrap();
    let paths = paths(dir.path());
    let file = paths.state.clone();
    let good = record(2, "2025-01-02T03:04:05Z", "{}");
    let refused = |reason: &str| {
        let result = loaded(dir.path());
        let error = result["error"].as_str().unwrap();
        assert!(error.contains(reason), "{result}");
    };
    let chmod = |path: &Path, mode| {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    };

    put(&file, &good);
    for mode in [0o640, 0o602] {
        chmod(&file, mode);
        refused("not trusted");
    }
    chmod(&file, 0o600);
    chmod(file.parent().unwrap(), 0o777);
    refused("not trusted");
    chmod(file.parent().unwrap(), 0o700);
    assert_eq!(loaded(dir.path())["generation"], 2);

    let target = dir.path().join("elsewhere/record.json");
    put(&target, &good);
    fs::remove_file(&file).unwrap();
    symlink(&target, &file).unwrap();
    refused("symbolic link");
    fs::remove_file(&file).unwrap();
    fs::create_dir(&file).unwrap();
    refused("not trusted");
    fs::remove_dir(&file).unwrap();
    put(&file, "");
    fs::File::options()
        .write(true)
        .open(&file)
        .unwrap()
        .set_len(MAX_RECORD + 1)
        .unwrap();
    refused("too large");
}

#[test]
fn a_record_is_not_written_where_it_would_not_be_read() {
    let dir = tempfile::tempdir().unwrap();
    let shared = dir.path().join("shared");
    fs::create_dir(&shared).unwrap();
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o777)).unwrap();
    let path = shared.join("record.json");
    let error = replace_file(&path, |file| file.write_all(b"{}")).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert!(!path.exists());
}

#[test]
fn a_write_that_stops_half_way_leaves_the_record_before_it() {
    let dir = tempfile::tempdir().unwrap();
    let path = paths(dir.path()).state;
    let good = record(2, "2025-01-02T03:04:05Z", "{}");
    put(&path, &good);
    let entries = || fs::read_dir(path.parent().unwrap()).unwrap().count();

    let full = replace_file(&path, |file| {
        file.write_all(b"{\"version\":1,")?;
        Err(io::ErrorKind::StorageFull.into())
    });
    assert_eq!(full.unwrap_err().kind(), io::ErrorKind::StorageFull);
    assert_eq!(fs::read_to_string(&path).unwrap(), good);
    assert_eq!(entries(), 1);

    // What a run that died mid-write leaves behind.
    let leftover = path.with_file_name(".firewall-last-good.tmp");
    put(&leftover, "{\"version\":1,");
    assert_eq!(loaded(dir.path())["generation"], 2);
    replace_file(&path, |file| file.write_all(good.as_bytes())).unwrap();
    assert_eq!(entries(), 1);
}

#[test]
fn without_a_fallback_only_the_state_path_is_used() {
    let dir = tempfile::tempdir().unwrap();
    let paths = LastGoodPaths {
        state: dir.path().join("only.json"),
        fallback: None,
        shared: None,
    };
    put(&paths.state, &record(3, "2025-01-02T03:04:05Z", "{}"));
    let (found, path) = LastGood::new(paths.clone()).load().0.unwrap();
    assert_eq!((found.generation, path), (3, paths.state));
}

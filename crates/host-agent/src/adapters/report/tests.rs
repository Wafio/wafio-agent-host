use std::{
    fs,
    time::{Duration, UNIX_EPOCH},
};

use serde::Deserialize;
use serde_json::Value;
use wafio_host_golden::{Case, assert_matches, load_in_dir};

use super::*;

#[derive(Deserialize)]
struct Input {
    #[serde(default)]
    files: BTreeMap<String, String>,
    #[serde(default)]
    component_paths: BTreeMap<String, PathBuf>,
}

#[test]
fn golden_data_file_status() {
    // The paths of the cases depend on the directory of each run.
    for at in 0.. {
        let dir = tempfile::tempdir().expect("directory");
        let mut cases = load_in_dir::<Vec<Case<Input>>>("secdata_status", dir.path());
        if at == cases.len() {
            break;
        }
        let case = cases.swap_remove(at);
        for (name, content) in &case.input.files {
            let file = dir.path().join(name);
            fs::create_dir_all(file.parent().expect("parent")).expect("directories");
            fs::write(&file, content).expect("write");
            let written = fs::File::options().write(true).open(&file).expect("open");
            // 2025-01-02T03:04:05Z, the time of the goldens.
            written
                .set_modified(UNIX_EPOCH + Duration::from_secs(1_735_787_045))
                .expect("time");
        }
        let status = security_data(dir.path(), &case.input.component_paths);
        let status: Value = serde_json::from_slice(&status).expect("JSON");
        assert_matches(&case.name, &case.expected()["status"], &status);
    }
}

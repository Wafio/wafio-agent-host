use super::*;

#[test]
fn the_pin_directory_goes_with_what_the_agent_left_in_it() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("wafio");
    fs::create_dir(&dir).unwrap();
    for name in ["wafio_config", "trace_config_map"] {
        fs::write(dir.join(name), "").unwrap();
    }

    remove_pin_dir(&dir).unwrap();

    assert!(!dir.exists());
    remove_pin_dir(&dir).unwrap();
}

#[test]
fn what_others_pinned_under_the_path_stays() {
    let root = tempfile::tempdir().unwrap();
    let other = root.path().join("other_tool");
    fs::write(&other, "").unwrap();
    fs::create_dir(root.path().join("wafio_directory")).unwrap();
    fs::write(root.path().join("wafio_config"), "").unwrap();

    remove_pin_dir(root.path()).unwrap();

    assert!(other.exists());
    assert!(root.path().join("wafio_directory").exists());
    assert!(!root.path().join("wafio_config").exists());
}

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
    // The prefixes of the agent's maps do not make a pin the agent's.
    let others = ["other_tool", "trace_other_tool", "wafio_other_tool"];
    for name in others.iter().chain(&["wafio_config"]) {
        fs::write(root.path().join(name), "").unwrap();
    }
    fs::create_dir(root.path().join("wafio_jail")).unwrap();

    remove_pin_dir(root.path()).unwrap();

    for name in others {
        assert!(root.path().join(name).exists(), "{name}");
    }
    assert!(root.path().join("wafio_jail").exists());
    assert!(!root.path().join("wafio_config").exists());
}

/// `/sys/fs/bpf` as the pin path: the kernel never removes a mount point, and `/` is the one every test has.
#[test]
fn a_pin_path_that_is_a_mount_point_is_no_error() {
    remove_pin_dir(Path::new("/")).unwrap();
}

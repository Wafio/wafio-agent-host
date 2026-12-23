use std::fs;

use super::*;

#[test]
fn a_pin_path_off_the_bpf_filesystem_gives_way_to_the_default() {
    let dir = tempfile::tempdir().unwrap();
    for requested in [dir.path().join("not/yet/there"), "pins".into()] {
        assert_eq!(pin_dir(requested), Path::new(DEFAULT_PIN_PATH));
    }
}

#[test]
fn the_bpf_filesystem_is_known_where_it_is_mounted() {
    let mounted =
        fs::read_to_string("/proc/mounts").is_ok_and(|mounts| mounts.contains(" /sys/fs/bpf bpf "));
    assert_eq!(on_bpffs(Path::new("/sys/fs/bpf")), mounted);
}

#[test]
fn the_limit_of_open_files_is_raised_to_the_hard_one() {
    raise_file_limit();
    let limit = getrlimit(Resource::Nofile);
    assert_eq!(limit.current, limit.maximum);
}

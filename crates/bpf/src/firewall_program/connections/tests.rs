use std::{
    fs::{self, Permissions},
    os::unix::fs::{PermissionsExt, symlink},
};

use super::*;

fn refused(path: &Path, owner: u32) -> String {
    private(path, owner).unwrap_err().to_string()
}

#[test]
fn only_what_the_agent_alone_can_write_is_read() {
    let dir = tempfile::tempdir().unwrap();
    let owner = geteuid().as_raw();
    let pins = dir.path().join("pins");
    fs::create_dir(&pins).unwrap();
    let mode = |mode| fs::set_permissions(&pins, Permissions::from_mode(mode)).unwrap();

    assert!(!private(&pins.join(CONNECTIONS), owner).unwrap());
    mode(0o700);
    assert!(private(&pins, owner).unwrap());
    for writable in [0o720, 0o702] {
        mode(writable);
        assert_eq!(
            refused(&pins, owner),
            format!("{} is not private to the agent", pins.display())
        );
    }
    mode(0o700);
    assert!(refused(&pins, owner + 1).ends_with("is not private to the agent"));

    let link = dir.path().join("link");
    symlink(&pins, &link).unwrap();
    assert!(refused(&link, owner).ends_with("is not private to the agent"));
}

#[test]
fn without_a_pin_there_are_no_earlier_connections() {
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), Permissions::from_mode(0o700)).unwrap();

    assert!(earlier(dir.path()).unwrap().is_none());
    assert!(earlier(&dir.path().join("none")).unwrap().is_none());
}

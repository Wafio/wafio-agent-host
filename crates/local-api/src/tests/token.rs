//! The token of a run and the file it goes to.

use std::{
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::Path,
};

use crate::{LocalToken, TokenError};

fn mode(path: &Path) -> u32 {
    fs::metadata(path).expect("the file").permissions().mode() & 0o777
}

fn published(path: &Path) -> String {
    let text = fs::read_to_string(path).expect("the file");
    text.strip_suffix('\n').expect("a line").to_owned()
}

fn takes(token: &LocalToken, value: &str) -> bool {
    token.authorizes(Some(format!("Bearer {value}").as_bytes()))
}

/// A group of this user, as `/etc/group` names it.
fn own_group(dir: &Path) -> (String, u32) {
    let id = fs::metadata(dir).expect("the directory").gid();
    let groups = fs::read_to_string("/etc/group").expect("the groups");
    let name = groups.lines().find_map(|line| {
        let mut fields = line.split(':');
        let name = fields.next()?;
        (fields.nth(1)? == id.to_string()).then(|| name.to_owned())
    });
    (name.expect("a named group"), id)
}

#[test]
fn each_start_writes_a_new_token_for_its_owner() {
    let dir = tempfile::tempdir().expect("a directory");
    let path = dir.path().join("run/host-agent.token");

    let (first, written) = LocalToken::publish(&path, None);
    written.expect("a token file");
    let text = published(&path);
    assert_eq!(text.len(), 64);
    assert!(text.bytes().all(|byte| byte.is_ascii_hexdigit()));
    assert!(takes(&first, &text));
    assert_eq!(mode(&path), 0o600);

    let (second, written) = LocalToken::publish(&path, Some("  "));
    written.expect("a token file");
    assert_ne!(published(&path), text);
    assert!(takes(&second, &published(&path)) && !takes(&second, &text));
    let left: Vec<_> = fs::read_dir(path.parent().expect("the directory"))
        .expect("a listing")
        .collect();
    assert_eq!(left.len(), 1, "no temporary file stays");
}

#[test]
fn a_group_may_read_the_file() {
    let dir = tempfile::tempdir().expect("a directory");
    let path = dir.path().join("token");
    let (name, id) = own_group(dir.path());

    let (_, written) = LocalToken::publish(&path, Some(&name));
    written.expect("a token file");
    assert_eq!(mode(&path), 0o640);
    assert_eq!(fs::metadata(&path).expect("the file").gid(), id);
}

#[test]
fn an_unknown_group_leaves_the_file_to_its_owner() {
    let dir = tempfile::tempdir().expect("a directory");
    let path = dir.path().join("token");

    let (token, written) = LocalToken::publish(&path, Some("wafio-no-such-group"));
    let error = written.expect_err("no such group");
    assert!(matches!(error, TokenError::Group(ref name) if name == "wafio-no-such-group"));
    assert_eq!(mode(&path), 0o600);
    assert!(takes(&token, &published(&path)));
}

#[test]
fn a_token_that_cannot_be_written_stays_with_the_api() {
    let dir = tempfile::tempdir().expect("a directory");
    let file = dir.path().join("file");
    fs::write(&file, "").expect("a file");

    let (token, written) = LocalToken::publish(&file.join("token"), None);
    assert!(matches!(written, Err(TokenError::Write { .. })));
    assert!(!takes(&token, ""));
    assert!(!takes(&token, "x"));
    assert_eq!(format!("{token:?}"), "LocalToken");
}

#[test]
fn only_the_token_in_the_bearer_scheme_is_taken() {
    let token = LocalToken::fixed("0123abcd");
    for header in ["Bearer 0123abcd", "bearer 0123abcd", "BEARER   0123abcd  "] {
        assert!(token.authorizes(Some(header.as_bytes())), "{header:?}");
    }
    for header in [
        "",
        "Bearer",
        "Bearer ",
        "Bearer 0123abc",
        "Bearer 0123abcde",
        "Bearer 0123ABCD",
        "Basic 0123abcd",
        "Bearer0123abcd",
        "0123abcd",
    ] {
        assert!(!token.authorizes(Some(header.as_bytes())), "{header:?}");
    }
    assert!(!token.authorizes(None));
    assert!(!token.authorizes(Some(b"\xff\xfe\xfd\xfc\xfb\xfa\xf9 0123abcd")));

    let none = LocalToken::fixed("");
    for header in ["", "Bearer ", "Bearer x"] {
        assert!(!none.authorizes(Some(header.as_bytes())), "{header:?}");
    }
}

#[test]
fn the_jail_token_goes_beside_the_full_one_for_a_group() {
    let dir = tempfile::tempdir().expect("a directory");
    let full = dir.path().join("host-agent.token");
    let jail = dir.path().join("host-agent-jail.token");
    let (name, _) = own_group(dir.path());
    assert!(LocalToken::publish_jail(&full, None, Some("  ")).is_none());
    assert!(!jail.exists(), "no group to read it");

    let (name, other) = (Some(name.as_str()), Some("wafio-no-such-group"));
    for (jail_group, token_group, expected) in [
        (None, name, 0o640),
        (Some(" "), name, 0o640),
        (name, other, 0o640),
        (other, name, 0o600),
    ] {
        let (first, written) = LocalToken::publish(&full, None);
        written.expect("a token file");
        let token = LocalToken::publish_jail(&full, jail_group, token_group).expect("a token");
        assert!(takes(&token, &published(&jail)));
        assert!(!takes(&first, &published(&jail)));
        assert_eq!(mode(&jail), expected);
        assert_eq!(mode(&full), 0o600);
    }
}

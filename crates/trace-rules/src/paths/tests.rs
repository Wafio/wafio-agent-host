use super::*;

#[test]
fn an_absolute_path_is_cleaned_as_go_cleans_it() {
    for (path, cleaned) in [
        ("/", "/"),
        ("//", "/"),
        ("/etc/passwd", "/etc/passwd"),
        ("/etc//passwd", "/etc/passwd"),
        ("/etc/./passwd", "/etc/passwd"),
        ("/var//tmp/./x", "/var/tmp/x"),
        ("/etc/ssl/", "/etc/ssl"),
        ("/etc/ssl/.", "/etc/ssl"),
        ("/a/b/../c", "/a/c"),
        ("/..", "/"),
        ("/../../etc/shadow", "/etc/shadow"),
        ("/a/..b/c..", "/a/..b/c.."),
    ] {
        assert_eq!(clean(path), cleaned, "{path}");
    }
    for relative in ["", "a//b", "../x", "./x"] {
        assert_eq!(clean(relative), relative);
    }
}

#[test]
fn a_clean_path_is_not_copied() {
    assert!(matches!(clean("/usr/lib/libc.so.6"), Cow::Borrowed(_)));
}

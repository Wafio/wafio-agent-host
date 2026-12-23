//! The text of a `/proc/<pid>/exe` link: a path, marked when the file it named was replaced or removed.

use std::{
    ffi::{OsStr, OsString},
    os::unix::ffi::{OsStrExt, OsStringExt},
};

const DELETED: &[u8] = b" (deleted)";

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ExeLink {
    /// Without the mark and with the dot segments resolved.
    pub path: OsString,
    pub deleted: bool,
}

impl ExeLink {
    pub fn parse(link: &OsStr) -> Self {
        let text = link.as_bytes();
        let path = without_mark(text);
        Self {
            path: OsString::from_vec(clean(path)),
            deleted: path.len() != text.len(),
        }
    }
}

pub(crate) fn without_mark(link: &[u8]) -> &[u8] {
    link.strip_suffix(DELETED).unwrap_or(link)
}

/// `path` as the link of a removed file reads.
pub(crate) fn marked_deleted(path: &OsStr) -> OsString {
    OsString::from_vec([path.as_bytes(), DELETED].concat())
}

/// Lexical: no repeated or final slash, no `.`, and `..` eats the part before it.
pub(crate) fn clean(path: &[u8]) -> Vec<u8> {
    let rooted = path.first() == Some(&b'/');
    let mut parts: Vec<&[u8]> = Vec::new();
    for part in path.split(|&byte| byte == b'/') {
        match part {
            b"" | b"." => {}
            b".." if parts.last().is_some_and(|last| *last != b"..") => {
                parts.pop();
            }
            b".." if rooted => {}
            _ => parts.push(part),
        }
    }
    let mut cleaned = if rooted { vec![b'/'] } else { Vec::new() };
    cleaned.extend(parts.join(&b'/'));
    if cleaned.is_empty() {
        cleaned.push(b'.');
    }
    cleaned
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_replaced_binary_reads_as_its_path() {
        let link = ExeLink::parse(OsStr::new("/usr/sbin/sshd (deleted)"));
        assert_eq!(
            (link.path.to_str(), link.deleted),
            (Some("/usr/sbin/sshd"), true)
        );
        let link = ExeLink::parse(OsStr::new("/usr/sbin/(deleted)"));
        assert!(!link.deleted);
    }

    #[test]
    fn dot_segments_are_resolved_without_the_filesystem() {
        for (path, cleaned) in [
            ("/usr/sbin/../sbin/./sshd", "/usr/sbin/sshd"),
            ("//a//b/", "/a/b"),
            ("/..", "/"),
            ("/../../a", "/a"),
            ("a/../..", ".."),
            ("", "."),
        ] {
            assert_eq!(clean(path.as_bytes()), cleaned.as_bytes(), "{path}");
        }
    }
}

//! Text out of the byte fields of a ring record.

use std::borrow::Cow;

/// Bytes that are not UTF-8 become one replacement character each.
pub(crate) fn lossy(bytes: &[u8]) -> Cow<'_, str> {
    if let Ok(text) = std::str::from_utf8(bytes) {
        return Cow::Borrowed(text);
    }
    let mut text = String::with_capacity(bytes.len());
    for chunk in bytes.utf8_chunks() {
        text.push_str(chunk.valid());
        text.extend(chunk.invalid().iter().map(|_| char::REPLACEMENT_CHARACTER));
    }
    Cow::Owned(text)
}

/// A field up to its first NUL, or all of it without one.
pub(crate) fn until_nul(field: &[u8]) -> &[u8] {
    field.split(|&byte| byte == 0).next().unwrap_or_default()
}

/// [`until_nul`] as text.
pub(crate) fn c_string(field: &[u8]) -> Box<str> {
    lossy(until_nul(field)).into()
}

/// The `argv` region: NUL-separated strings, joined with one space.
pub(crate) fn joined(region: &[u8]) -> Box<str> {
    // Most events have no arguments: the empty end is skipped 16 bytes at a time, not one.
    let (_, words) = region.as_rchunks::<16>();
    let empty = words.iter().rev().take_while(|&&word| word == [0; 16]);
    let region = region
        .get(..region.len() - 16 * empty.count())
        .unwrap_or(region);
    let end = region.iter().rposition(|&byte| byte != 0);
    let used = region
        .get(..end.map_or(0, |last| last + 1))
        .unwrap_or(region);
    let mut text = String::with_capacity(used.len());
    for part in used
        .split(|&byte| byte == 0)
        .filter(|part| !part.is_empty())
    {
        if !text.is_empty() {
            text.push(' ');
        }
        text.push_str(&lossy(part));
    }
    text.into_boxed_str()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arguments_are_joined_across_runs_of_nul() {
        let mut region = [0; 1024];
        region[..2].copy_from_slice(b"-c");
        region[128..135].copy_from_slice(b"echo hi");
        region[256] = b'x';
        assert_eq!(&*joined(&region), "-c echo hi x");
        assert_eq!(&*joined(&[0; 1024]), "");
        assert_eq!(&*joined(&[b'a'; 16]), "aaaaaaaaaaaaaaaa");
        assert_eq!(&*joined(b"\0\0a\0\0b\0"), "a b");
        let mut long = [0; 100];
        long[3] = b'z';
        assert_eq!(&*joined(&long), "z");
    }

    #[test]
    fn every_byte_that_is_not_utf8_counts_once() {
        assert_eq!(lossy(b"a\xe2\x82("), "a\u{fffd}\u{fffd}(");
        assert_eq!(&*c_string(b"sh\0rest"), "sh");
        assert_eq!(&*c_string(b"0123456789abcdef"), "0123456789abcdef");
    }
}

//! Reads a tar stream just far enough to take one file out of it.

use std::io::{self, Read, Write};

use super::archive::{UnpackError, copy, read_failed};

const BLOCK: usize = 512;

/// Writes the first regular file whose name ends with `member` to `out` and returns its size, `None` without one. The
/// name only selects: where the file goes is the caller's choice.
// shortcut: no GNU or PAX long names. MaxMind's member names fit the 100 bytes of a plain header.
pub(super) fn extract(
    archive: &mut impl Read,
    member: &str,
    out: &mut dyn Write,
) -> Result<Option<u64>, UnpackError> {
    while let Some(header) = next_header(archive)? {
        if header.is_file && header.name().ends_with(member.as_bytes()) {
            take(archive, header.size, out)?;
            return Ok(Some(header.size));
        }
        let padded = header.size.next_multiple_of(BLOCK as u64);
        take(archive, padded, &mut io::sink())?;
    }
    Ok(None)
}

struct Header {
    block: [u8; BLOCK],
    size: u64,
    is_file: bool,
}

impl Header {
    fn name(&self) -> &[u8] {
        let field = &self.block[..100];
        field.split(|&byte| byte == 0).next().unwrap_or(field)
    }
}

/// The next header, `None` at the end of the archive.
fn next_header(archive: &mut impl Read) -> Result<Option<Header>, UnpackError> {
    let mut block = [0; BLOCK];
    let mut filled = 0;
    while filled < BLOCK {
        match archive.read(&mut block[filled..]) {
            Ok(0) if filled == 0 => return Ok(None),
            Ok(0) => return Err(invalid("unexpected EOF")),
            Ok(count) => filled += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(read_failed(error)),
        }
    }
    // Blocks of zeros mark the end.
    if block == [0; BLOCK] {
        return Ok(None);
    }
    // The checksum counts its own field as spaces.
    let sum: u64 = block
        .iter()
        .enumerate()
        .map(|(at, &byte)| u64::from(if (148..156).contains(&at) { b' ' } else { byte }))
        .sum();
    let size = number(&block[124..136]).filter(|_| number(&block[148..156]) == Some(sum));
    let size = size.ok_or_else(|| invalid("invalid tar header"))?;
    let is_file = matches!(block[156], b'0' | 0);
    Ok(Some(Header {
        block,
        size,
        is_file,
    }))
}

/// A number field: octal digits padded with spaces or zero bytes, nothing for zero.
fn number(field: &[u8]) -> Option<u64> {
    let digits = str::from_utf8(field).ok()?.trim_matches([' ', '\0']);
    match digits {
        "" => Some(0),
        _ => u64::from_str_radix(digits, 8).ok(),
    }
}

fn take(archive: &mut impl Read, size: u64, out: &mut dyn Write) -> Result<(), UnpackError> {
    if copy(&mut archive.by_ref().take(size), out)? < size {
        return Err(invalid("unexpected EOF"));
    }
    Ok(())
}

fn invalid(reason: &str) -> UnpackError {
    UnpackError::Content(format!("tar: {reason}"))
}

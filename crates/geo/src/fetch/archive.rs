//! Unpacks the gzip and tar forms the databases come in, with a cap on the unpacked size.

use std::io::{self, Read, Write};

use bytes::Bytes;
use flate2::bufread::MultiGzDecoder;

use super::tar;

/// A body as a provider sends it.
pub(super) enum Download {
    Gzip(Bytes),
    /// A gzipped tar archive; the member whose name ends with `member` is the database.
    TarGz {
        archive: Bytes,
        member: String,
    },
}

#[derive(Debug)]
pub(super) enum UnpackError {
    Content(String),
    Write(io::Error),
}

/// Writes the database to `out` and returns its size. The gzip stream is read to its end, so its checksum and length are
/// verified before the caller keeps what was written.
pub(super) fn unpack(
    download: &Download,
    limit: u64,
    out: &mut dyn Write,
) -> Result<u64, UnpackError> {
    match download {
        Download::Gzip(body) => copy(&mut Capped::new(body, limit), out),
        Download::TarGz { archive, member } => {
            let mut stream = Capped::new(archive, limit);
            let size = tar::extract(&mut stream, member, out)?;
            // The checksum follows the last member.
            copy(&mut stream, &mut io::sink())?;
            size.ok_or_else(|| {
                UnpackError::Content(format!("{member} not found in MaxMind archive"))
            })
        }
    }
}

/// Copies from the unpacked stream, telling its errors from those of `to`.
pub(super) fn copy(from: &mut impl Read, to: &mut dyn Write) -> Result<u64, UnpackError> {
    let mut buffer = vec![0; 64 << 10];
    let mut total = 0;
    loop {
        let count = match from.read(&mut buffer) {
            Ok(0) => return Ok(total),
            Ok(count) => count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(read_failed(error)),
        };
        to.write_all(&buffer[..count]).map_err(UnpackError::Write)?;
        total += count as u64;
    }
}

pub(super) fn read_failed(error: io::Error) -> UnpackError {
    UnpackError::Content(format!("gzip: {error}"))
}

/// A gzip stream that fails once it has unpacked more than it may.
struct Capped<'a> {
    stream: MultiGzDecoder<&'a [u8]>,
    left: u64,
}

impl<'a> Capped<'a> {
    fn new(compressed: &'a [u8], limit: u64) -> Self {
        Self {
            stream: MultiGzDecoder::new(compressed),
            left: limit,
        }
    }
}

impl Read for Capped<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let count = self.stream.read(buffer)?;
        self.left = self
            .left
            .checked_sub(count as u64)
            .ok_or_else(|| io::Error::other("it unpacks past the size limit"))?;
        Ok(count)
    }
}

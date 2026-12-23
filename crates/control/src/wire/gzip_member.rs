//! One gzip member for each batch, padded where the control plane would refuse its ratio.
//! The control plane inflates a member only if it declares at most 64 times its own size.

use std::io::{self, Write};

use flate2::{Compression, write::GzEncoder};

pub(crate) const MAX_RATIO: usize = 64;
const TRAILER: usize = 8;
/// A deflate block that stores nothing. It may follow a sync flush, which ends on a byte boundary.
const EMPTY_BLOCK: [u8; 5] = [0, 0, 0, 0xff, 0xff];

pub(crate) struct Member {
    pub bytes: Vec<u8>,
    pub padded: bool,
}

/// `None`: send the batch plain.
pub(crate) fn encode(body: &[u8]) -> Option<Member> {
    let min = body.len().div_ceil(MAX_RATIO);
    let bytes = deflate(body, 0).ok()?;
    if bytes.len() >= min {
        return Some(Member {
            bytes,
            padded: false,
        });
    }
    let bytes = deflate(body, min).ok()?;
    Some(Member {
        bytes,
        padded: true,
    })
}

fn deflate(body: &[u8], min: usize) -> io::Result<Vec<u8>> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(body)?;
    if min > 0 {
        encoder.flush()?;
        while encoder.get_ref().len() + TRAILER < min {
            encoder.get_mut().extend_from_slice(&EMPTY_BLOCK);
        }
    }
    encoder.finish()
}

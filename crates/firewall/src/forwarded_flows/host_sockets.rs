//! The TCP connections of this host's sockets, as `/proc/net/tcp` and `tcp6` list them.

use std::{
    io::{self, BufRead},
    net::IpAddr,
};

use wafio_host_bpf::abi::{Be16, ConnKey, IpKey};

use crate::keys::PROTO_TCP;

const LISTEN: &str = "0A";
const TIME_WAIT: &str = "06";

/// Calls `visit` with every connection of the content, keyed as the host sends it.
pub(crate) fn parse(content: impl BufRead, visit: &mut dyn FnMut(ConnKey)) -> io::Result<()> {
    for line in content.lines() {
        let line = line?;
        // sl local remote state ...
        let mut fields = line.split_whitespace().skip(1);
        let (Some(local), Some(remote), Some(state)) =
            (fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        if state == LISTEN || state == TIME_WAIT {
            continue;
        }
        if let (Some((src, src_port)), Some((dst, dst_port))) = (end(local), end(remote)) {
            visit(ConnKey {
                src,
                dst,
                src_port,
                dst_port,
                proto: PROTO_TCP,
                ..ConnKey::default()
            });
        }
    }
    Ok(())
}

/// The address as words in the byte order of the host, a colon and the port, all in hex.
fn end(field: &str) -> Option<(IpKey, Be16)> {
    let (address, port) = field.split_once(':')?;
    if port.len() != 4 {
        return None;
    }
    let port = u16::from_str_radix(port, 16).ok()?;
    let mut bytes = Vec::with_capacity(16);
    for word in address.as_bytes().chunks(8) {
        let word = std::str::from_utf8(word)
            .ok()
            .filter(|word| word.len() == 8)?;
        bytes.extend(u32::from_str_radix(word, 16).ok()?.to_ne_bytes());
    }
    let v4 = <[u8; 4]>::try_from(bytes.as_slice()).map(IpAddr::from);
    let address = v4.or_else(|_| <[u8; 16]>::try_from(bytes.as_slice()).map(IpAddr::from));
    Some((IpKey::from(address.ok()?), Be16::from(port)))
}

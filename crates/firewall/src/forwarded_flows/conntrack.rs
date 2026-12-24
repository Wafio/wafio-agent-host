//! The kernel's connection table over netlink: its TCP connections, and what the programs would hold for each.

use std::{collections::BTreeSet, io, net::IpAddr, ops::ControlFlow, time::Instant};

use rustix::{
    io::Errno,
    net::{
        AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType, netlink, recv, send,
        socket_with, sockopt,
    },
};
use wafio_host_bpf::abi::{Be16, CONN_HOST_ACKED, CONN_OUTBOUND, CONN_VERIFIED, ConnKey, IpKey};

use crate::keys::PROTO_TCP;

/// `IPS_ASSURED`: both sides sent, the handshake is over.
const ASSURED: u32 = 1 << 2;
/// The states of the table (`enum tcp_conntrack`) in which data can still come: established to close wait.
const ESTABLISHED: u8 = 3;
const CLOSE_WAIT: u8 = 5;

// Attribute types of `linux/netfilter/nfnetlink_conntrack.h`.
const TUPLE_ORIG: u16 = 1;
const TUPLE_REPLY: u16 = 2;
const STATUS: u16 = 3;
const PROTOINFO: u16 = 4;
const PROTOINFO_TCP: u16 = 1;
const TCP_STATE: u16 = 1;
const TUPLE_IP: u16 = 1;
const TUPLE_PROTO: u16 = 2;
const IP_V4_SRC: u16 = 1;
const IP_V4_DST: u16 = 2;
const IP_V6_SRC: u16 = 3;
const IP_V6_DST: u16 = 4;
const PROTO_NUM: u16 = 1;
const PROTO_SRC_PORT: u16 = 2;
const PROTO_DST_PORT: u16 = 3;
/// The flags without the type of an attribute.
const TYPE_MASK: u16 = 0x3fff;

const NETLINK_HEADER: usize = 16;
const NFGENMSG: usize = 4;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
/// `NFNL_SUBSYS_CTNETLINK` and `IPCTNL_MSG_CT_GET`.
const CT_GET: u16 = (1 << 8) | 1;
/// `NLM_F_REQUEST | NLM_F_DUMP`.
const DUMP: u16 = 0x301;

/// A TCP connection of the table: the addresses and ports of the opener's packets and of the answers, each as it comes in
/// to this host.
#[derive(Clone, Copy, Debug)]
pub(crate) struct CtFlow {
    pub orig: ConnKey,
    pub reply: ConnKey,
    /// One side has sent its FIN.
    pub closing: bool,
}

/// Where the route to an address leads.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Route {
    pub link: u32,
    /// An address of this host.
    pub local: bool,
}

/// A key and the marks of its value in `wafio_conntrack`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Entry {
    pub key: ConnKey,
    pub mark: u32,
}

pub(crate) fn reverse(key: &ConnKey) -> ConnKey {
    ConnKey {
        src: key.dst,
        dst: key.src,
        src_port: key.dst_port,
        dst_port: key.src_port,
        ..*key
    }
}

impl CtFlow {
    /// What the programs on an interface would hold for this connection, with `over` the links whose packets pass it: an
    /// outbound entry when the answers come in there, an inbound one when the opener's packets do. A socket on this host
    /// needs none: the programs prove it.
    pub fn entries(
        &self,
        over: &BTreeSet<u32>,
        route: &mut dyn FnMut(IpKey) -> Route,
    ) -> Vec<Entry> {
        let (opener, server) = (route(self.orig.src), route(self.reply.src));
        let out = reverse(&self.reply);
        if out == self.orig && (opener.local || server.local) {
            return Vec::new();
        }
        let mut entries = Vec::new();
        if over.contains(&server.link) {
            entries.push(Entry {
                key: out,
                mark: CONN_OUTBOUND,
            });
        }
        if over.contains(&opener.link) && (out != self.orig || entries.is_empty()) {
            entries.push(Entry {
                key: self.orig,
                mark: CONN_VERIFIED | CONN_HOST_ACKED,
            });
        }
        entries
    }
}

/// The value at a path of nested attributes, the last one of a repeated type; `None` for a list cut short.
fn attribute<'a>(mut bytes: &'a [u8], path: &[u16]) -> Option<&'a [u8]> {
    for &wanted in path {
        let mut found = None;
        while let &[low, high, kind_low, kind_high, ..] = bytes {
            let length = usize::from(u16::from_ne_bytes([low, high]));
            let value = bytes.get(4..length)?;
            if u16::from_ne_bytes([kind_low, kind_high]) & TYPE_MASK == wanted {
                found = Some(value);
            }
            bytes = bytes.get(length.next_multiple_of(4)..).unwrap_or_default();
        }
        bytes = found?;
    }
    Some(bytes)
}

fn address(bytes: &[u8]) -> Option<IpKey> {
    let v4 = <[u8; 4]>::try_from(bytes).map(IpAddr::from);
    let address = v4.or_else(|_| <[u8; 16]>::try_from(bytes).map(IpAddr::from));
    address.ok().map(IpKey::from)
}

/// One direction of a TCP connection.
fn tuple(bytes: &[u8]) -> Option<ConnKey> {
    let ip = attribute(bytes, &[TUPLE_IP])?;
    let proto = attribute(bytes, &[TUPLE_PROTO])?;
    let (src, dst) = match attribute(ip, &[IP_V4_SRC]) {
        Some(src) => (src, attribute(ip, &[IP_V4_DST])?),
        None => (attribute(ip, &[IP_V6_SRC])?, attribute(ip, &[IP_V6_DST])?),
    };
    let port = |kind| {
        let bytes = attribute(proto, &[kind])?;
        <[u8; 2]>::try_from(bytes)
            .ok()
            .map(|bytes| Be16::from(u16::from_be_bytes(bytes)))
    };
    let key = ConnKey {
        src: address(src)?,
        dst: address(dst)?,
        src_port: port(PROTO_SRC_PORT)?,
        dst_port: port(PROTO_DST_PORT)?,
        proto: PROTO_TCP,
        ..ConnKey::default()
    };
    (attribute(proto, &[PROTO_NUM])? == [PROTO_TCP] && key.src.family == key.dst.family)
        .then_some(key)
}

/// One message of the table's dump. `None` for anything but a TCP connection that both sides use.
pub(crate) fn parse(message: &[u8]) -> Option<CtFlow> {
    let attributes = message.get(NFGENMSG..)?;
    let status = <[u8; 4]>::try_from(attribute(attributes, &[STATUS])?).ok()?;
    let &[state] = attribute(attributes, &[PROTOINFO, PROTOINFO_TCP, TCP_STATE])? else {
        return None;
    };
    if u32::from_be_bytes(status) & ASSURED == 0 || !(ESTABLISHED..=CLOSE_WAIT).contains(&state) {
        return None;
    }
    Some(CtFlow {
        orig: tuple(attribute(attributes, &[TUPLE_ORIG])?)?,
        reply: tuple(attribute(attributes, &[TUPLE_REPLY])?)?,
        closing: state != ESTABLISHED,
    })
}

#[derive(Debug)]
pub(crate) enum DumpError {
    TimedOut,
    Read(io::Error),
}

impl From<Errno> for DumpError {
    fn from(error: Errno) -> Self {
        match error {
            Errno::AGAIN => Self::TimedOut,
            error => Self::Read(error.into()),
        }
    }
}

/// Calls `visit` with each entry of the table until it breaks or `until` passes. The socket is its own: closing it ends
/// the dump, which would run to its end.
pub(crate) fn dump(
    until: Instant,
    visit: &mut dyn FnMut(&[u8]) -> ControlFlow<()>,
) -> Result<(), DumpError> {
    let socket = socket_with(
        AddressFamily::NETLINK,
        SocketType::RAW,
        SocketFlags::CLOEXEC,
        Some(netlink::NETFILTER),
    )?;
    // The header and an `nfgenmsg` of every family.
    let mut request = [0; NETLINK_HEADER + NFGENMSG];
    let length = request.len() as u32;
    request[0..4].copy_from_slice(&length.to_ne_bytes());
    request[4..6].copy_from_slice(&CT_GET.to_ne_bytes());
    request[6..8].copy_from_slice(&DUMP.to_ne_bytes());
    send(&socket, &request, SendFlags::empty())?;
    let mut buffer = vec![0; 32 * 1024];
    loop {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(DumpError::TimedOut);
        }
        sockopt::set_socket_timeout(&socket, sockopt::Timeout::Recv, Some(left))?;
        let read = match recv(&socket, &mut buffer[..], RecvFlags::empty()) {
            Ok((read, _)) => read,
            Err(Errno::INTR) => continue,
            Err(error) => return Err(error.into()),
        };
        let mut rest = buffer.get(..read).unwrap_or_default();
        while let &[a, b, c, d, low, high, ..] = rest {
            let length = u32::from_ne_bytes([a, b, c, d]) as usize;
            let Some(payload) = rest.get(NETLINK_HEADER..length) else {
                let cut = io::Error::from(io::ErrorKind::InvalidData);
                return Err(DumpError::Read(cut));
            };
            match u16::from_ne_bytes([low, high]) {
                NLMSG_DONE => return failure(payload),
                NLMSG_ERROR => failure(payload)?,
                _ => {
                    if visit(payload).is_break() {
                        return Ok(());
                    }
                }
            }
            rest = rest.get(length.next_multiple_of(4)..).unwrap_or_default();
        }
    }
}

/// The errno that ends a dump, 0 for none.
fn failure(payload: &[u8]) -> Result<(), DumpError> {
    match payload
        .first_chunk::<4>()
        .map(|raw| i32::from_ne_bytes(*raw))
    {
        Some(errno) if errno < 0 => Err(DumpError::Read(io::Error::from_raw_os_error(-errno))),
        _ => Ok(()),
    }
}

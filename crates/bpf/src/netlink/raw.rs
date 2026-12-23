//! Whether a filter dump lists anything at all, read from the message headers alone. The decoder behind rtnetlink drops
//! a message it cannot parse, and a filter of other software must not be missed when the qdisc is about to go.

use std::io;

use netlink_packet_route::RouteNetlinkMessage;
use rtnetlink::{
    packet_core::{NLMSG_DONE, NLMSG_ERROR, NetlinkBuffer, NetlinkMessage},
    sys::{Socket, SocketAddr, protocols::NETLINK_ROUTE},
};

const RTM_NEWTFILTER: u16 = 44;

/// Sends the dump request on a socket of its own.
pub(super) fn lists_a_filter(mut request: NetlinkMessage<RouteNetlinkMessage>) -> io::Result<bool> {
    request.finalize();
    let mut bytes = vec![0; request.buffer_len()];
    request.serialize(&mut bytes);
    let socket = Socket::new(NETLINK_ROUTE)?;
    socket.send_to(&bytes, &SocketAddr::new(0, 0), 0)?;
    loop {
        let (datagram, _) = socket.recv_from_full()?;
        if let Some(answer) = read(&datagram)? {
            return Ok(answer);
        }
    }
}

/// `None` while the dump goes on.
pub(super) fn read(mut datagram: &[u8]) -> io::Result<Option<bool>> {
    while !datagram.is_empty() {
        let message = NetlinkBuffer::new_checked(datagram).map_err(io::Error::other)?;
        match message.message_type() {
            RTM_NEWTFILTER => return Ok(Some(true)),
            NLMSG_DONE => return Ok(Some(false)),
            NLMSG_ERROR => {
                let code = message.payload().first_chunk().copied();
                let code = code.map_or(0, i32::from_ne_bytes).saturating_neg();
                return Err(io::Error::from_raw_os_error(code));
            }
            _ => {}
        }
        let length = (message.length() as usize).next_multiple_of(4);
        datagram = datagram.get(length..).unwrap_or_default();
    }
    Ok(None)
}

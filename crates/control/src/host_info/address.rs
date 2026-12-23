//! The first IPv4 address of an interface that is up, asked of the kernel over netlink.

use std::{fs, net::Ipv4Addr};

use rustix::net::{
    AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType, recv, send, socket_with,
};

const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const RTM_NEWADDR: u16 = 20;
const RTM_GETADDR: u16 = 22;
const DUMP_REQUEST: u16 = 0x301;
const AF_INET: u8 = 2;
const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const IFA_LABEL: u16 = 3;
const HEADER: usize = 16;
const ADDRESS_HEADER: usize = 8;
const REQUEST: usize = HEADER + ADDRESS_HEADER;

#[derive(Debug, PartialEq)]
pub(super) struct Address {
    pub ip: Ipv4Addr,
    pub interface: String,
}

/// Addresses come in the order of the interface index, so this is the first card.
pub(super) fn primary() -> Option<Address> {
    dump()
        .ok()?
        .into_iter()
        .find(|address| !address.ip.is_loopback() && is_up(&address.interface))
}

fn is_up(label: &str) -> bool {
    // A label such as eth0:1 names an alias of eth0.
    let interface = label.split_once(':').map_or(label, |(name, _)| name);
    fs::read_to_string(format!("/sys/class/net/{interface}/flags"))
        .ok()
        .and_then(|flags| u32::from_str_radix(flags.trim().trim_start_matches("0x"), 16).ok())
        .is_some_and(|flags| flags & 1 != 0)
}

fn dump() -> rustix::io::Result<Vec<Address>> {
    // No protocol means NETLINK_ROUTE.
    let socket = socket_with(
        AddressFamily::NETLINK,
        SocketType::RAW,
        SocketFlags::CLOEXEC,
        None,
    )?;
    let mut request = [0; REQUEST];
    request[..4].copy_from_slice(&(REQUEST as u32).to_ne_bytes());
    request[4..6].copy_from_slice(&RTM_GETADDR.to_ne_bytes());
    request[6..8].copy_from_slice(&DUMP_REQUEST.to_ne_bytes());
    request[HEADER] = AF_INET;
    send(&socket, &request, SendFlags::empty())?;

    let mut addresses = Vec::new();
    let mut buffer = vec![0; 32 * 1024];
    loop {
        let (length, _) = recv(&socket, &mut buffer[..], RecvFlags::empty())?;
        if length == 0 || read_messages(&buffer[..length], &mut addresses) {
            return Ok(addresses);
        }
    }
}

/// Adds the addresses of one datagram; true at the end of the dump.
pub(super) fn read_messages(mut data: &[u8], addresses: &mut Vec<Address>) -> bool {
    while let Some(header) = data.first_chunk::<HEADER>() {
        let length = u32::from_ne_bytes([header[0], header[1], header[2], header[3]]) as usize;
        let kind = u16::from_ne_bytes([header[4], header[5]]);
        let Some(body) = data.get(HEADER..length) else {
            return true;
        };
        match kind {
            NLMSG_DONE | NLMSG_ERROR => return true,
            RTM_NEWADDR => addresses.extend(read_address(body)),
            _ => {}
        }
        data = data.get(length.next_multiple_of(4)..).unwrap_or_default();
    }
    false
}

fn read_address(body: &[u8]) -> Option<Address> {
    if *body.first()? != AF_INET {
        return None;
    }
    let mut attributes = body.get(ADDRESS_HEADER..)?;
    let (mut local, mut address, mut interface) = (None, None, None);
    while let Some(header) = attributes.first_chunk::<4>() {
        let length = usize::from(u16::from_ne_bytes([header[0], header[1]]));
        let value = attributes.get(4..length)?;
        match u16::from_ne_bytes([header[2], header[3]]) {
            IFA_LOCAL => local = value.first_chunk::<4>().copied(),
            IFA_ADDRESS => address = value.first_chunk::<4>().copied(),
            IFA_LABEL => interface = value.split(|byte| *byte == 0).next(),
            _ => {}
        }
        attributes = attributes
            .get(length.next_multiple_of(4)..)
            .unwrap_or_default();
    }
    Some(Address {
        // On a point-to-point link the address attribute is the peer's.
        ip: Ipv4Addr::from(local.or(address)?),
        interface: String::from_utf8_lossy(interface?).into_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attribute(kind: u16, value: &[u8]) -> Vec<u8> {
        let mut bytes = ((value.len() + 4) as u16).to_ne_bytes().to_vec();
        bytes.extend(kind.to_ne_bytes());
        bytes.extend(value);
        bytes.resize(bytes.len().next_multiple_of(4), 0);
        bytes
    }

    fn message(kind: u16, body: &[u8]) -> Vec<u8> {
        let mut bytes = ((body.len() + HEADER) as u32).to_ne_bytes().to_vec();
        bytes.extend(kind.to_ne_bytes());
        bytes.resize(HEADER, 0);
        bytes.extend(body);
        bytes
    }

    #[test]
    fn reads_a_dump() {
        let mut body = vec![AF_INET, 24, 0, 0, 2, 0, 0, 0];
        body.extend(attribute(IFA_ADDRESS, &[10, 0, 0, 1]));
        body.extend(attribute(IFA_LOCAL, &[10, 0, 0, 2]));
        body.extend(attribute(IFA_LABEL, b"eth0\0"));
        let mut data = message(RTM_NEWADDR, &body);
        data.extend(message(NLMSG_DONE, &[0; 4]));
        let mut addresses = Vec::new();
        assert!(read_messages(&data, &mut addresses));
        let expected = Address {
            ip: Ipv4Addr::new(10, 0, 0, 2),
            interface: "eth0".into(),
        };
        assert_eq!(addresses, [expected]);
    }

    #[test]
    fn truncated_data_ends_the_dump() {
        let data = message(RTM_NEWADDR, &[AF_INET, 24, 0, 0, 2, 0, 0, 0, 200, 0]);
        let mut addresses = Vec::new();
        read_messages(&data[..data.len() - 1], &mut addresses);
        read_messages(&data, &mut addresses);
        assert!(addresses.is_empty());
    }

    #[test]
    fn the_running_kernel_answers_without_loopback() {
        assert!(
            dump()
                .expect("netlink")
                .iter()
                .any(|address| address.ip.is_loopback())
        );
        assert!(primary().is_none_or(|address| !address.ip.is_loopback()));
    }
}

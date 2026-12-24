//! What the tests make in the lab VM: links, the kernel's connection table, loopback connections and the log.

use std::{
    io::{Read, Seek},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpListener, TcpStream},
    sync::Arc,
};

use netlink_packet_route::address::{AddressAttribute, AddressFlags};
use rtnetlink::{Handle, LinkBridge, LinkDummy, RouteMessageBuilder};
use rustix::net::{
    AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType, netlink, recv, send, socket_with,
};

use super::super::{super::PROTO_TCP, ct_message};
use crate::link_stack;

/// Sends one request to the conntrack subsystem and takes its acknowledgement.
fn request(kind: u16, flags: u16, payload: &[u8]) {
    let mut request = Vec::new();
    request.extend((16 + payload.len() as u32).to_ne_bytes());
    request.extend(((1_u16 << 8) | kind).to_ne_bytes());
    request.extend(flags.to_ne_bytes());
    request.extend([0; 8]);
    request.extend(payload);
    let socket = socket_with(
        AddressFamily::NETLINK,
        SocketType::RAW,
        SocketFlags::CLOEXEC,
        Some(netlink::NETFILTER),
    )
    .unwrap();
    send(&socket, &request, SendFlags::empty()).unwrap();
    let mut answer = [0; 8192];
    let (read, _) = recv(&socket, &mut answer[..], RecvFlags::empty()).unwrap();
    let error = i32::from_ne_bytes(answer[16..20].try_into().unwrap());
    assert!(
        read >= 20 && error == 0,
        "conntrack request {kind}: {error}"
    );
}

/// Adds a TCP connection to the kernel's table, assured and in the given state.
pub(super) fn add_to_table(orig: [&str; 2], reply: [&str; 2], state: u8) {
    let mut payload = ct_message(orig, reply, PROTO_TCP, state, 0x0e);
    // CTA_TIMEOUT, seconds.
    payload.extend(8_u16.to_ne_bytes());
    payload.extend(7_u16.to_ne_bytes());
    payload.extend(600_u32.to_be_bytes());
    // IPCTNL_MSG_CT_NEW with NLM_F_REQUEST, ACK, EXCL and CREATE.
    request(0, 0x605, &payload);
}

/// Empties the kernel's table, which the tests share.
pub(super) fn flush_table() {
    // IPCTNL_MSG_CT_DELETE without a tuple, NLM_F_REQUEST and ACK.
    request(2, 0x5, &[0; 4]);
}

/// A bridge over `wan` with the addresses and default routes of the host, and a container network on `lan`.
pub(super) struct Network {
    runtime: tokio::runtime::Runtime,
    handle: Handle,
    links: Vec<u32>,
    pub wan: u32,
}

impl Network {
    /// `None` outside the lab VM.
    pub fn new() -> Option<Self> {
        std::env::var_os("WAFIO_TEST_BPF_DIR")?;
        flush_table();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let entered = runtime.enter();
        let (connection, handle, _) = rtnetlink::new_connection().unwrap();
        tokio::spawn(connection);
        drop(entered);
        let mut network = Self {
            runtime,
            handle,
            links: Vec::new(),
            wan: 0,
        };
        network.add(LinkBridge::new("br").up().build());
        let bridge = network.index("br");
        network.links.push(bridge);
        network.add(LinkDummy::new("wan").controller(bridge).up().build());
        network.wan = network.index("wan");
        network.links.push(network.wan);
        network.add(LinkDummy::new("lan").up().build());
        let lan = network.index("lan");
        network.links.push(lan);
        network.address(bridge, "198.51.100.1", 24);
        network.address(bridge, "2001:db8::1", 64);
        network.address(lan, "172.17.0.1", 16);
        network.address(lan, "fd00::1", 64);
        network.default_routes(bridge);
        Some(network)
    }

    fn add(&self, message: netlink_packet_route::link::LinkMessage) {
        let added = self.handle.link().add(message).execute();
        self.runtime.block_on(added).unwrap();
    }

    fn index(&self, name: &str) -> u32 {
        let links = self.runtime.block_on(link_stack::links(&self.handle));
        let link = links.unwrap().into_iter().find(|link| link.name == name);
        link.unwrap().index
    }

    fn address(&self, link: u32, address: &str, prefix: u8) {
        let address = address.parse().unwrap();
        let mut add = self.handle.address().add(link, address, prefix);
        add.message_mut()
            .attributes
            .push(AddressAttribute::Flags(AddressFlags::Nodad));
        self.runtime.block_on(add.execute()).unwrap();
    }

    fn default_routes(&self, link: u32) {
        let v4 = RouteMessageBuilder::<Ipv4Addr>::new()
            .output_interface(link)
            .gateway(Ipv4Addr::new(198, 51, 100, 254))
            .build();
        let v6 = RouteMessageBuilder::<Ipv6Addr>::new()
            .output_interface(link)
            .gateway("2001:db8::fe".parse().unwrap())
            .build();
        for route in [v4, v6] {
            let added = self.handle.route().add(route).execute();
            self.runtime.block_on(added).unwrap();
        }
    }
}

impl Drop for Network {
    fn drop(&mut self) {
        for &link in &self.links {
            let _ = self
                .runtime
                .block_on(self.handle.link().del(link).execute());
        }
    }
}

/// What `work` logged on this thread.
pub(super) fn logged(work: impl FnOnce()) -> String {
    let file = Arc::new(tempfile::tempfile().unwrap());
    let subscriber = tracing_subscriber::fmt()
        .with_writer(Arc::clone(&file))
        .finish();
    tracing::subscriber::with_default(subscriber, work);
    let mut text = String::new();
    let mut file = file.as_ref();
    file.rewind().unwrap();
    file.read_to_string(&mut text).unwrap();
    text
}

/// An established TCP connection on loopback, both ends held open: a server on a wildcard listener and its client.
pub(super) struct Loopback {
    pub host: IpAddr,
    pub server_port: u16,
    pub client_port: u16,
    _ends: (TcpListener, TcpStream, TcpStream),
}

pub(super) fn established(v6: bool) -> Loopback {
    let host: IpAddr = if v6 {
        Ipv6Addr::LOCALHOST.into()
    } else {
        Ipv4Addr::LOCALHOST.into()
    };
    let listener = TcpListener::bind("[::]:0").unwrap();
    let server_port = listener.local_addr().unwrap().port();
    let client = TcpStream::connect((host, server_port)).unwrap();
    let client_port = client.local_addr().unwrap().port();
    let (server, _) = listener.accept().unwrap();
    Loopback {
        host,
        server_port,
        client_port,
        _ends: (listener, client, server),
    }
}

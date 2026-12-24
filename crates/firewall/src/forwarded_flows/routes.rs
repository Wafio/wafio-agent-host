//! What the take-over asks the routing netlink: the links whose packets pass the interface, and where routes lead.

use std::{
    collections::{BTreeSet, HashMap},
    io,
    net::IpAddr,
    pin::pin,
    time::Duration,
};

use netlink_packet_route::{
    AddressFamily,
    route::{RouteAttribute, RouteMessage, RouteType},
};
use tokio::runtime::Runtime;
use tokio_stream::StreamExt;
use wafio_host_bpf::abi::IpKey;

use super::conntrack::Route;
use crate::link_stack;

const QUERY_TIMEOUT: Duration = Duration::from_secs(5);

/// A runtime of its own: use it from a blocking thread, never from an async task.
pub(crate) struct Netlink {
    runtime: Runtime,
    handle: rtnetlink::Handle,
    /// Asked once per address: the table holds many connections of few hosts.
    known: HashMap<IpKey, Route>,
}

impl Netlink {
    pub fn connect() -> io::Result<Self> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()?;
        let entered = runtime.enter();
        let (connection, handle, _) = rtnetlink::new_connection()?;
        tokio::spawn(connection);
        drop(entered);
        Ok(Self {
            runtime,
            handle,
            known: HashMap::new(),
        })
    }

    /// The link of the index, the masters above it and their VLANs.
    pub fn over(&self, index: u32) -> io::Result<BTreeSet<u32>> {
        let links = self.runtime.block_on(async {
            let links = tokio::time::timeout(QUERY_TIMEOUT, link_stack::links(&self.handle));
            links.await.unwrap_or_else(|late| Err(late.into()))
        })?;
        Ok(link_stack::stack(index, &links))
    }

    /// Link 0, which is none, for an address without a route.
    pub fn route(&mut self, to: IpKey) -> Route {
        if let Some(route) = self.known.get(&to) {
            return *route;
        }
        let route = to
            .address()
            .and_then(|address| self.runtime.block_on(lookup(&self.handle, address)))
            .unwrap_or_default();
        self.known.insert(to, route);
        route
    }
}

async fn lookup(handle: &rtnetlink::Handle, to: IpAddr) -> Option<Route> {
    let mut message = RouteMessage::default();
    (
        message.header.address_family,
        message.header.destination_prefix_length,
    ) = match to {
        IpAddr::V4(_) => (AddressFamily::Inet, 32),
        IpAddr::V6(_) => (AddressFamily::Inet6, 128),
    };
    message
        .attributes
        .push(RouteAttribute::Destination(to.into()));
    let mut replies = pin!(handle.route().get(message).execute());
    let reply = tokio::time::timeout(QUERY_TIMEOUT, replies.next()).await;
    let reply = reply.ok()??.ok()?;
    let link = reply
        .attributes
        .iter()
        .find_map(|attribute| match attribute {
            RouteAttribute::Oif(link) => Some(*link),
            _ => None,
        });
    Some(Route {
        link: link.unwrap_or_default(),
        local: reply.header.kind == RouteType::Local,
    })
}

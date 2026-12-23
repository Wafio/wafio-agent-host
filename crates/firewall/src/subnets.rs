//! The subnets of one interface, over netlink.

use std::{io, net::IpAddr, pin::pin, time::Duration};

use netlink_packet_route::address::{AddressAttribute, AddressMessage};
use tokio_stream::StreamExt;
use wafio_host_model::ip::IpPrefix;

#[cfg(test)]
mod tests;

const QUERY_TIMEOUT: Duration = Duration::from_secs(5);

/// Loopback left out. Call from a blocking thread, never from an async task: the requests run on a runtime of their own.
pub(crate) fn of_interface(name: &str) -> io::Result<Vec<IpPrefix>> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()?;
    runtime.block_on(async {
        let answered = tokio::time::timeout(QUERY_TIMEOUT, addresses(name)).await;
        answered.unwrap_or_else(|late| Err(late.into()))
    })
}

async fn addresses(name: &str) -> io::Result<Vec<IpPrefix>> {
    let (connection, handle, _) = rtnetlink::new_connection()?;
    tokio::spawn(connection);
    let mut links = pin!(handle.link().get().match_name(name.to_owned()).execute());
    let link = links
        .next()
        .await
        .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?
        .map_err(io::Error::other)?;
    let request = handle
        .address()
        .get()
        .set_link_index_filter(link.header.index);
    let mut messages = pin!(request.execute());
    let mut subnets = Vec::new();
    while let Some(message) = messages.next().await {
        subnets.extend(subnet_of(&message.map_err(io::Error::other)?));
    }
    Ok(subnets)
}

/// On a point-to-point link `Address` is the peer, so `Local` wins.
fn subnet_of(message: &AddressMessage) -> Option<IpPrefix> {
    let attribute = |local: bool| {
        message
            .attributes
            .iter()
            .find_map(|attribute| match attribute {
                AddressAttribute::Local(ip) if local => Some(*ip),
                AddressAttribute::Address(ip) if !local => Some(*ip),
                _ => None,
            })
    };
    let address: IpAddr = attribute(true).or_else(|| attribute(false))?;
    let subnet = IpPrefix::new(address, message.header.prefix_len)?;
    (!subnet.address().is_loopback()).then_some(subnet)
}

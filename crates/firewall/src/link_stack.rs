//! The interfaces whose packets pass the attached one: the bond or bridge it is a member of, and a VLAN on any of them.
//! Routes and addresses name only the upper ones.

use std::{collections::BTreeSet, io};

use netlink_packet_route::link::{InfoKind, LinkAttribute, LinkInfo, LinkMessage};
use tokio_stream::StreamExt;

#[cfg(test)]
mod tests;

#[derive(Debug, Default)]
pub(crate) struct Link {
    pub index: u32,
    pub name: String,
    /// The bond or bridge this one is a member of.
    pub master: Option<u32>,
    /// The interface below, of a VLAN.
    pub vlan_of: Option<u32>,
}

/// `index` and the ones above it.
pub(crate) fn stack(index: u32, links: &[Link]) -> BTreeSet<u32> {
    let mut stack = BTreeSet::from([index]);
    loop {
        let above: Vec<u32> = links
            .iter()
            .flat_map(|link| {
                let master = link.master.filter(|_| stack.contains(&link.index));
                let vlan = link
                    .vlan_of
                    .filter(|below| stack.contains(below))
                    .map(|_| link.index);
                [master, vlan]
            })
            .flatten()
            .filter(|upper| !stack.contains(upper))
            .collect();
        if above.is_empty() {
            return stack;
        }
        stack.extend(above);
    }
}

fn link_of(message: &LinkMessage) -> Link {
    let mut link = Link {
        index: message.header.index,
        ..Link::default()
    };
    let (mut below, mut vlan) = (None, false);
    for attribute in &message.attributes {
        match attribute {
            LinkAttribute::IfName(name) => link.name.clone_from(name),
            LinkAttribute::Controller(master) => link.master = Some(*master),
            // Of other kinds this is a peer, perhaps one of another namespace.
            LinkAttribute::Link(index) => below = Some(*index),
            LinkAttribute::LinkInfo(infos) => {
                vlan = infos
                    .iter()
                    .any(|info| matches!(info, LinkInfo::Kind(InfoKind::Vlan)));
            }
            _ => {}
        }
    }
    link.vlan_of = below.filter(|_| vlan);
    link
}

/// Every interface of this host.
pub(crate) async fn links(handle: &rtnetlink::Handle) -> io::Result<Vec<Link>> {
    let mut messages = handle.link().get().execute();
    let mut links = Vec::new();
    while let Some(message) = messages.next().await {
        links.push(link_of(&message.map_err(io::Error::other)?));
    }
    Ok(links)
}

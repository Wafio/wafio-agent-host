//! Adds, lists and removes clsact filters and the clsact qdisc of one interface.
//!
//! Never remove a filter with rtnetlink's `TrafficFilterDelRequest`: it names no priority, and the kernel then removes
//! every filter of the hook, those of other software too. List the filters, pick ours by the handle and the `wafio_`
//! prefix of the name, and send a raw `DelTrafficFilter` with the ifindex, parent, handle and `tcm_info` of the listed
//! filter. Refuse one whose priority is 0. An add request holds the protocol in network byte order.

mod raw;
#[cfg(test)]
mod tests;

use std::{
    future::poll_fn,
    io,
    os::fd::{AsRawFd, BorrowedFd},
    pin::pin,
};

use futures_core::Stream;
use netlink_packet_route::{
    RouteNetlinkMessage,
    link::{LinkAttribute, LinkMessage, LinkXdp},
    tc::{TcAttribute, TcBpfFlags, TcFilterBpfOption, TcHandle, TcHeader, TcMessage, TcOption},
};
use rtnetlink::packet_core::{
    NLM_F_ACK, NLM_F_CREATE, NLM_F_DUMP, NLM_F_EXCL, NLM_F_REQUEST, NetlinkMessage, NetlinkPayload,
};

const ETH_P_ALL: u16 = 3;
const BPF: &str = "bpf";
const CLSACT: &str = "clsact";

/// One of the two places of a clsact qdisc that take filters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Hook {
    Ingress,
    Egress,
}

impl Hook {
    fn parent(self) -> TcHandle {
        let minor = match self {
            Self::Ingress => TcHandle::MIN_INGRESS,
            Self::Egress => TcHandle::MIN_EGRESS,
        };
        TcHandle {
            major: 0xffff,
            minor,
        }
    }
}

/// What holds the place of the clsact qdisc.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Qdisc {
    Absent,
    Clsact,
    /// Another qdisc, such as `ingress`, by its kind.
    Other(String),
}

/// A filter as the kernel lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Filter {
    pub(crate) handle: u32,
    /// `priority << 16 | protocol`, as listed.
    pub(crate) info: u32,
    /// Only BPF filters have a name and a program.
    pub(crate) name: Option<String>,
    pub(crate) program_id: Option<u32>,
}

impl Filter {
    pub(crate) fn priority(&self) -> u16 {
        u16::try_from(self.info >> 16).unwrap_or(u16::MAX)
    }
}

/// A BPF filter in direct-action mode for every protocol.
pub(crate) struct NewFilter<'a> {
    pub(crate) name: &'a str,
    pub(crate) handle: u32,
    pub(crate) priority: u16,
    pub(crate) program: BorrowedFd<'a>,
}

/// The requests the agent makes about one interface.
pub(crate) trait Clsact {
    fn qdisc(&mut self) -> io::Result<Qdisc>;
    fn add_qdisc(&mut self) -> io::Result<()>;
    fn remove_qdisc(&mut self) -> io::Result<()>;
    /// The filters the decoder can read.
    fn filters(&mut self, hook: Hook) -> io::Result<Vec<Filter>>;
    /// Whether the hook lists any filter, readable or not.
    fn has_filters(&mut self, hook: Hook) -> io::Result<bool>;
    fn add_filter(&mut self, hook: Hook, filter: &NewFilter<'_>) -> io::Result<()>;
    fn remove_filter(&mut self, hook: Hook, filter: &Filter) -> io::Result<()>;
}

/// A netlink socket on a runtime of its own. Do not keep it: a runtime must not drop inside an async task.
pub(crate) struct Netlink {
    runtime: tokio::runtime::Runtime,
    handle: rtnetlink::Handle,
    interface: i32,
}

impl Netlink {
    pub(crate) fn open(interface: u32) -> io::Result<Self> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .build()?;
        let entered = runtime.enter();
        let (connection, handle, _) = rtnetlink::new_connection()?;
        runtime.spawn(connection);
        drop(entered);
        Ok(Self {
            runtime,
            handle,
            interface: i32::try_from(interface).map_err(io::Error::other)?,
        })
    }

    /// The messages the kernel answers with, or the error it refused the request with.
    fn request(
        &mut self,
        message: RouteNetlinkMessage,
        flags: u16,
    ) -> io::Result<Vec<RouteNetlinkMessage>> {
        let mut request = NetlinkMessage::from(message);
        request.header.flags = NLM_F_REQUEST | flags;
        let handle = &mut self.handle;
        self.runtime.block_on(async {
            let mut responses = pin!(handle.request(request).map_err(io::Error::other)?);
            let mut replies = Vec::new();
            while let Some(response) = poll_fn(|cx| responses.as_mut().poll_next(cx)).await {
                match response.payload {
                    NetlinkPayload::InnerMessage(message) => replies.push(message),
                    NetlinkPayload::Error(error) if error.raw_code() != 0 => {
                        return Err(error.to_io());
                    }
                    _ => {}
                }
            }
            Ok(replies)
        })
    }

    fn change(&mut self, message: RouteNetlinkMessage, flags: u16) -> io::Result<()> {
        self.request(message, NLM_F_ACK | flags).map(drop)
    }

    /// The id of the XDP program on the interface, whoever put it there.
    pub(crate) fn xdp_program(&mut self) -> io::Result<Option<u32>> {
        let mut message = LinkMessage::default();
        message.header.index = u32::try_from(self.interface).map_err(io::Error::other)?;
        let replies = self.request(RouteNetlinkMessage::GetLink(message), 0)?;
        Ok(replies.into_iter().find_map(|reply| match reply {
            RouteNetlinkMessage::NewLink(link) => xdp_program_of(&link),
            _ => None,
        }))
    }
}

/// With programs in two modes at once the kernel names each mode and no single program.
fn xdp_program_of(link: &LinkMessage) -> Option<u32> {
    let attributes = link
        .attributes
        .iter()
        .filter_map(|attribute| match attribute {
            LinkAttribute::Xdp(xdp) => Some(xdp),
            _ => None,
        });
    attributes.flatten().find_map(|xdp| match xdp {
        LinkXdp::ProgId(id)
        | LinkXdp::DrvProgId(id)
        | LinkXdp::SkbProgId(id)
        | LinkXdp::HwProgId(id) => Some(*id),
        _ => None,
    })
}

impl Clsact for Netlink {
    fn qdisc(&mut self) -> io::Result<Qdisc> {
        let message = RouteNetlinkMessage::GetQueueDiscipline(TcMessage::default());
        let replies = self.request(message, NLM_F_DUMP)?;
        let listed = replies.into_iter().filter_map(|reply| match reply {
            RouteNetlinkMessage::NewQueueDiscipline(qdisc) => Some(qdisc),
            _ => None,
        });
        Ok(clsact_place(listed, self.interface))
    }

    fn add_qdisc(&mut self) -> io::Result<()> {
        let message = RouteNetlinkMessage::NewQueueDiscipline(clsact_message(self.interface));
        self.change(message, NLM_F_CREATE | NLM_F_EXCL)
    }

    fn remove_qdisc(&mut self) -> io::Result<()> {
        let message = RouteNetlinkMessage::DelQueueDiscipline(clsact_message(self.interface));
        self.change(message, 0)
    }

    fn filters(&mut self, hook: Hook) -> io::Result<Vec<Filter>> {
        let replies = self.request(filter_dump(self.interface, hook), NLM_F_DUMP)?;
        Ok(replies
            .into_iter()
            .filter_map(|reply| match reply {
                RouteNetlinkMessage::NewTrafficFilter(filter) => Some(listed_filter(filter)),
                _ => None,
            })
            .collect())
    }

    fn has_filters(&mut self, hook: Hook) -> io::Result<bool> {
        let mut request = NetlinkMessage::from(filter_dump(self.interface, hook));
        request.header.flags = NLM_F_REQUEST | NLM_F_DUMP;
        raw::lists_a_filter(request)
    }

    fn add_filter(&mut self, hook: Hook, filter: &NewFilter<'_>) -> io::Result<()> {
        let message = add_message(self.interface, hook, filter)?;
        self.change(
            RouteNetlinkMessage::NewTrafficFilter(message),
            NLM_F_CREATE | NLM_F_EXCL,
        )
    }

    fn remove_filter(&mut self, hook: Hook, filter: &Filter) -> io::Result<()> {
        let message = remove_message(self.interface, hook, filter)?;
        self.change(RouteNetlinkMessage::DelTrafficFilter(message), 0)
    }
}

fn filter_dump(interface: i32, hook: Hook) -> RouteNetlinkMessage {
    let mut message = TcMessage::with_index(interface);
    message.header.parent = hook.parent();
    RouteNetlinkMessage::GetTrafficFilter(message)
}

fn clsact_message(interface: i32) -> TcMessage {
    let header = TcHeader {
        index: interface,
        handle: TcHandle {
            major: 0xffff,
            minor: 0,
        },
        parent: TcHandle::CLSACT,
        ..TcHeader::default()
    };
    TcMessage::from_parts(header, vec![TcAttribute::Kind(CLSACT.to_owned())])
}

/// Both hooks of a clsact qdisc hang off the same place, the one an `ingress` qdisc takes as well.
fn clsact_place(qdiscs: impl Iterator<Item = TcMessage>, interface: i32) -> Qdisc {
    let mut here = qdiscs
        .filter(|qdisc| qdisc.header.index == interface && qdisc.header.parent == TcHandle::CLSACT);
    let Some(qdisc) = here.next() else {
        return Qdisc::Absent;
    };
    let kind = qdisc
        .attributes
        .into_iter()
        .find_map(|attribute| match attribute {
            TcAttribute::Kind(kind) => Some(kind),
            _ => None,
        });
    match kind {
        Some(kind) if kind == CLSACT => Qdisc::Clsact,
        kind => Qdisc::Other(kind.unwrap_or_default()),
    }
}

fn listed_filter(filter: TcMessage) -> Filter {
    let mut listed = Filter {
        handle: filter.header.handle.into(),
        info: filter.header.info,
        name: None,
        program_id: None,
    };
    for attribute in filter.attributes {
        let TcAttribute::Options(options) = attribute else {
            continue;
        };
        for option in options {
            match option {
                TcOption::Bpf(TcFilterBpfOption::ProgName(name)) => listed.name = Some(name),
                TcOption::Bpf(TcFilterBpfOption::ProgId(id)) => listed.program_id = Some(id),
                _ => {}
            }
        }
    }
    listed
}

fn filter_header(interface: i32, hook: Hook, handle: u32, info: u32) -> TcHeader {
    TcHeader {
        index: interface,
        handle: TcHandle::from(handle),
        parent: hook.parent(),
        info,
        ..TcHeader::default()
    }
}

fn add_message(interface: i32, hook: Hook, filter: &NewFilter<'_>) -> io::Result<TcMessage> {
    let info = (u32::from(filter.priority) << 16) | u32::from(ETH_P_ALL.to_be());
    let program = u32::try_from(filter.program.as_raw_fd()).map_err(io::Error::other)?;
    let options = [
        TcFilterBpfOption::ProgFd(program),
        TcFilterBpfOption::ProgName(filter.name.to_owned()),
        TcFilterBpfOption::Flags(TcBpfFlags::DirectAction),
    ];
    Ok(TcMessage::from_parts(
        filter_header(interface, hook, filter.handle, info),
        vec![
            TcAttribute::Kind(BPF.to_owned()),
            TcAttribute::Options(options.into_iter().map(TcOption::Bpf).collect()),
        ],
    ))
}

/// Names one filter in full. With no priority the kernel would remove every filter of the hook.
fn remove_message(interface: i32, hook: Hook, filter: &Filter) -> io::Result<TcMessage> {
    if filter.priority() == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a filter without a priority is not removed",
        ));
    }
    Ok(TcMessage::from_parts(
        filter_header(interface, hook, filter.handle, filter.info),
        vec![TcAttribute::Kind(BPF.to_owned())],
    ))
}

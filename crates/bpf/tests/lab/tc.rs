//! The qdiscs and filters of `lo`, added and listed with requests of the test's own: what other software, and a killed
//! agent, would leave there.

use std::{
    future::poll_fn,
    os::fd::{AsRawFd, BorrowedFd},
    pin::pin,
};

use futures_core::Stream;
use netlink_packet_route::{
    RouteNetlinkMessage,
    tc::{TcAttribute, TcBpfFlags, TcFilterBpfOption, TcHandle, TcMessage, TcOption},
};
use rtnetlink::packet_core::{
    NLM_F_ACK, NLM_F_CREATE, NLM_F_DUMP, NLM_F_EXCL, NLM_F_REQUEST, NetlinkMessage, NetlinkPayload,
};

const LOOPBACK: i32 = 1;

pub const INGRESS: u16 = TcHandle::MIN_INGRESS;
pub const EGRESS: u16 = TcHandle::MIN_EGRESS;

pub struct Lo {
    runtime: tokio::runtime::Runtime,
    handle: rtnetlink::Handle,
}

/// A listed filter: its name, handle and priority.
pub type Listed = (String, u32, u16);

impl Lo {
    pub fn open() -> Self {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .build()
            .unwrap();
        let entered = runtime.enter();
        let (connection, handle, _) = rtnetlink::new_connection().unwrap();
        runtime.spawn(connection);
        drop(entered);
        Self { runtime, handle }
    }

    fn request(&mut self, message: RouteNetlinkMessage, flags: u16) -> Vec<RouteNetlinkMessage> {
        let mut request = NetlinkMessage::from(message);
        request.header.flags = NLM_F_REQUEST | flags;
        let handle = &mut self.handle;
        self.runtime.block_on(async {
            let mut responses = pin!(handle.request(request).unwrap());
            let mut replies = Vec::new();
            while let Some(response) = poll_fn(|cx| responses.as_mut().poll_next(cx)).await {
                match response.payload {
                    NetlinkPayload::InnerMessage(message) => replies.push(message),
                    NetlinkPayload::Error(error) => assert_eq!(error.raw_code(), 0, "{error}"),
                    _ => {}
                }
            }
            replies
        })
    }

    fn qdisc_message(kind: &str) -> TcMessage {
        let mut message = TcMessage::with_index(LOOPBACK);
        message.header.handle = TcHandle {
            major: 0xffff,
            minor: 0,
        };
        message.header.parent = TcHandle::CLSACT;
        message.attributes = vec![TcAttribute::Kind(kind.to_owned())];
        message
    }

    pub fn add_veth(&mut self, name: &str, peer: &str) {
        let message = rtnetlink::LinkVeth::new(name, peer).build();
        let add = self.handle.link().add(message).execute();
        self.runtime.block_on(add).unwrap();
    }

    /// Its peer goes with it.
    pub fn remove_link(&mut self, name: &str) {
        let index = std::fs::read_to_string(format!("/sys/class/net/{name}/ifindex")).unwrap();
        let remove = self
            .handle
            .link()
            .del(index.trim().parse().unwrap())
            .execute();
        self.runtime.block_on(remove).unwrap();
    }

    /// `clsact` or `ingress`.
    pub fn add_qdisc(&mut self, kind: &str) {
        let message = RouteNetlinkMessage::NewQueueDiscipline(Self::qdisc_message(kind));
        self.request(message, NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL);
    }

    pub fn remove_qdisc(&mut self, kind: &str) {
        let message = RouteNetlinkMessage::DelQueueDiscipline(Self::qdisc_message(kind));
        self.request(message, NLM_F_ACK);
    }

    /// The kind of the qdisc that holds the place of clsact.
    pub fn qdisc(&mut self) -> Option<String> {
        let message = RouteNetlinkMessage::GetQueueDiscipline(TcMessage::default());
        let here = self
            .request(message, NLM_F_DUMP)
            .into_iter()
            .find_map(|reply| match reply {
                RouteNetlinkMessage::NewQueueDiscipline(qdisc)
                    if qdisc.header.index == LOOPBACK
                        && qdisc.header.parent == TcHandle::CLSACT =>
                {
                    Some(qdisc)
                }
                _ => None,
            })?;
        here.attributes
            .into_iter()
            .find_map(|attribute| match attribute {
                TcAttribute::Kind(kind) => Some(kind),
                _ => None,
            })
    }

    fn filter_message(hook: u16, handle: u32, info: u32) -> TcMessage {
        let mut message = TcMessage::with_index(LOOPBACK);
        message.header.handle = TcHandle::from(handle);
        message.header.parent = TcHandle {
            major: 0xffff,
            minor: hook,
        };
        message.header.info = info;
        message
    }

    pub fn add_filter(
        &mut self,
        hook: u16,
        name: &str,
        handle: u32,
        priority: u16,
        program: BorrowedFd<'_>,
    ) {
        let info = (u32::from(priority) << 16) | u32::from(3_u16.to_be());
        let mut message = Self::filter_message(hook, handle, info);
        let options = [
            TcFilterBpfOption::ProgFd(u32::try_from(program.as_raw_fd()).unwrap()),
            TcFilterBpfOption::ProgName(name.to_owned()),
            TcFilterBpfOption::Flags(TcBpfFlags::DirectAction),
        ];
        message.attributes = vec![
            TcAttribute::Kind("bpf".to_owned()),
            TcAttribute::Options(options.into_iter().map(TcOption::Bpf).collect()),
        ];
        let message = RouteNetlinkMessage::NewTrafficFilter(message);
        self.request(message, NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL);
    }

    pub fn filters(&mut self, hook: u16) -> Vec<Listed> {
        let message = Self::filter_message(hook, 0, 0);
        let replies = self.request(RouteNetlinkMessage::GetTrafficFilter(message), NLM_F_DUMP);
        replies
            .into_iter()
            .filter_map(|reply| {
                let RouteNetlinkMessage::NewTrafficFilter(filter) = reply else {
                    return None;
                };
                let priority = u16::try_from(filter.header.info >> 16).unwrap();
                let name = filter.attributes.into_iter().find_map(|attribute| {
                    let TcAttribute::Options(options) = attribute else {
                        return None;
                    };
                    options.into_iter().find_map(|option| match option {
                        TcOption::Bpf(TcFilterBpfOption::ProgName(name)) => Some(name),
                        _ => None,
                    })
                })?;
                Some((name, filter.header.handle.into(), priority))
            })
            .collect()
    }
}

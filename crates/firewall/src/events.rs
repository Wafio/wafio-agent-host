//! Decodes the perf records and holds them for the send queue and for readers.

use std::{
    borrow::Cow,
    collections::VecDeque,
    fmt::Display,
    net::{IpAddr, Ipv6Addr},
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant},
};

use wafio_host_bpf::abi::{self, PerfEventData};
use wafio_host_model::{RecentPage, RecentRing, firewall::FirewallEvent};

use crate::clock::Now;

#[cfg(test)]
mod tests;

pub(crate) const QUEUE_CAPACITY: usize = 4096;
const RECENT_CAPACITY: usize = 1000;
const DEFAULT_LIMIT: usize = 100;
const LOST_LOG_INTERVAL: Duration = Duration::from_secs(10);

const TCP_FLAGS: [(u8, &str); 6] = [
    (0x01, "FIN"),
    (0x02, "SYN"),
    (0x04, "RST"),
    (0x08, "PSH"),
    (0x10, "ACK"),
    (0x20, "URG"),
];

/// Shared by the reader thread and the callers.
pub(crate) struct EventStore(Mutex<Held>);

struct Held {
    /// Events that wait to be sent, oldest first.
    queue: VecDeque<Arc<FirewallEvent>>,
    recent: RecentRing<Arc<FirewallEvent>>,
    counters: Counters,
    unlogged_lost: u64,
    lost_logged_at: Option<Instant>,
    /// Why no record arrives any more.
    ended: Option<String>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Counters {
    /// Records the kernel dropped because the perf buffer was full.
    pub lost: u64,
    pub decode_failures: u64,
    /// Events the full send queue dropped.
    pub dropped: u64,
}

pub(crate) fn protocol_name(proto: u8) -> Cow<'static, str> {
    match proto {
        1 => "ICMP".into(),
        6 => "TCP".into(),
        17 => "UDP".into(),
        58 => "ICMPv6".into(),
        other => format!("proto_{other}").into(),
    }
}

fn action_name(action: u8) -> Cow<'static, str> {
    match u32::from(action) {
        abi::ACTION_ALLOW => "allow".into(),
        abi::ACTION_DROP => "drop".into(),
        abi::ACTION_LOG => "log".into(),
        abi::ACTION_RATELIMIT => "ratelimit".into(),
        abi::ACTION_WOULD_DROP => "would_drop".into(),
        other => format!("unknown_{other}").into(),
    }
}

fn reason_name(reason: u8) -> Cow<'static, str> {
    match reason {
        abi::REASON_BLOCKLIST => "blocklist".into(),
        abi::REASON_RATELIMIT_PPS => "ratelimit_pps".into(),
        abi::REASON_RATELIMIT_BPS => "ratelimit_bps".into(),
        abi::REASON_SYNFLOOD => "synflood".into(),
        abi::REASON_CONNTRACK => "conntrack".into(),
        abi::REASON_GEOBLOCK => "geoblock".into(),
        abi::REASON_PORT_SCAN => "port_scan".into(),
        abi::REASON_ALLOWLIST => "allowlist".into(),
        abi::REASON_HTTP_PATTERN => "http_pattern".into(),
        abi::REASON_PAYLOAD_SIZE => "payload_size".into(),
        abi::REASON_PORT_POLICY => "port_policy".into(),
        abi::REASON_EGRESS_IP => "egress_ip".into(),
        abi::REASON_PACKET_PARSE => "packet_parse".into(),
        other => format!("unknown_{other}").into(),
    }
}

fn tcp_flags(flags: u8) -> Box<str> {
    let set: Vec<&str> = TCP_FLAGS
        .iter()
        .filter(|(bit, _)| flags & bit != 0)
        .map(|&(_, name)| name)
        .collect();
    set.join("|").into()
}

/// Only a drop by the port policy carries it.
fn icmp_type(record: &PerfEventData) -> Option<u8> {
    let judged = record.reason == abi::REASON_PORT_POLICY && matches!(record.proto, 1 | 58);
    (judged && record.tcp_flags != abi::ICMP_TYPE_UNREAD).then_some(record.tcp_flags)
}

pub(crate) fn decode(record: &PerfEventData, now: Now) -> FirewallEvent {
    // A packet the parser refused has no address.
    let address = |ip: abi::IpKey| ip.address().unwrap_or(IpAddr::V6(Ipv6Addr::UNSPECIFIED));
    let geoblock = record.reason == abi::REASON_GEOBLOCK;
    let geo_mode = match record.rule_id {
        abi::GEO_EVENT_BLOCK_MODE if geoblock => "block",
        abi::GEO_EVENT_ALLOW_MODE if geoblock => "allow",
        _ => "",
    };
    FirewallEvent {
        timestamp: now.wall_of(record.timestamp_ns),
        src_ip: address(record.src_ip),
        dst_ip: address(record.dst_ip),
        src_port: record.src_port.get(),
        dst_port: record.dst_port.get(),
        proto: protocol_name(record.proto),
        action: action_name(record.action),
        reason: reason_name(record.reason),
        tcp_flags: if record.proto == 6 {
            tcp_flags(record.tcp_flags)
        } else {
            Box::default()
        },
        icmp_type: icmp_type(record),
        pkt_len: record.pkt_len,
        rule_id: record.rule_id,
        geo_mode,
    }
}

impl EventStore {
    pub fn new() -> Self {
        Self(Mutex::new(Held {
            queue: VecDeque::new(),
            recent: RecentRing::new(RECENT_CAPACITY),
            counters: Counters::default(),
            unlogged_lost: 0,
            lost_logged_at: None,
            ended: None,
        }))
    }

    // A push or a count cannot leave the store half-written, so a poisoned lock is still usable.
    fn held(&self) -> std::sync::MutexGuard<'_, Held> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// One record off the perf buffer.
    pub fn record(&self, record: &[u8], now: Now) {
        match PerfEventData::from_record(record) {
            Some(record) => self.push(decode(&record, now)),
            None => self.held().counters.decode_failures += 1,
        }
    }

    pub fn push(&self, event: FirewallEvent) {
        let event = Arc::new(event);
        let mut held = self.held();
        held.recent.push(Arc::clone(&event));
        if held.queue.len() == QUEUE_CAPACITY {
            held.queue.pop_front();
            held.counters.dropped += 1;
        }
        held.queue.push_back(event);
    }

    /// Counts what the kernel dropped, and says so at most once per interval.
    pub fn lost(&self, samples: u64) {
        let mut held = self.held();
        held.counters.lost += samples;
        held.unlogged_lost += samples;
        let due = held
            .lost_logged_at
            .is_none_or(|at| at.elapsed() >= LOST_LOG_INTERVAL);
        if due {
            tracing::warn!("perf lost {} samples", held.unlogged_lost);
            held.unlogged_lost = 0;
            held.lost_logged_at = Some(Instant::now());
        }
    }

    /// A limit of 0 is 100.
    pub fn drain(&self, limit: usize, out: &mut Vec<FirewallEvent>) {
        let mut held = self.held();
        let count = or_default(limit).min(held.queue.len());
        out.extend(held.queue.drain(..count).map(Arc::unwrap_or_clone));
    }

    pub fn recent(&self, after: Option<u64>, limit: usize) -> RecentPage<Arc<FirewallEvent>> {
        self.held().recent.page(after, or_default(limit), |_| true)
    }

    pub fn pending(&self) -> usize {
        self.held().queue.len()
    }

    pub fn counters(&self) -> Counters {
        self.held().counters
    }

    /// A new reader follows the one that ended.
    pub fn reopen(&self) {
        self.held().ended = None;
    }

    /// No record arrives any more, for this reason; the status says so.
    pub fn end(&self, reason: impl Display) {
        let text = format!("no firewall events until the agent is restarted: {reason}");
        self.held().ended = Some(text);
    }

    pub fn ended(&self) -> Option<String> {
        self.held().ended.clone()
    }
}

fn or_default(limit: usize) -> usize {
    if limit == 0 { DEFAULT_LIMIT } else { limit }
}

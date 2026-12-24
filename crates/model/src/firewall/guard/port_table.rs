//! The port rules as the dataplane looks them up (`match_port_rule`).

use std::collections::HashMap;

use crate::{
    Timestamp,
    firewall::{PortPolicy, protocol_without_ports},
};

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Protocol {
    Any,
    Tcp,
    Udp,
    /// One without ports, by its number.
    Other(u8),
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Direction {
    Ingress,
    Egress,
    Both,
}

/// The key of a rule in the map.
pub(super) type Slot = (u16, Protocol, Direction);

/// As the agent writes it: an unknown protocol is any and an unknown direction is ingress.
pub(super) fn slot(port: u16, proto: &str, direction: &str) -> Slot {
    let protocol = match proto {
        "tcp" => Protocol::Tcp,
        "udp" => Protocol::Udp,
        _ => protocol_without_ports(proto).map_or(Protocol::Any, Protocol::Other),
    };
    let direction = match direction {
        "egress" => Direction::Egress,
        "both" => Direction::Both,
        _ => Direction::Ingress,
    };
    (port, protocol, direction)
}

pub(super) fn slot_of(rule: &PortPolicy) -> Slot {
    slot(rule.port, &rule.proto, &rule.direction)
}

/// The map after the rules are written in order.
pub(super) struct PortTable<'a> {
    rules: HashMap<Slot, &'a PortPolicy>,
}

impl<'a> PortTable<'a> {
    pub fn new(written: &'a [PortPolicy], now: Timestamp) -> Self {
        let mut rules = HashMap::with_capacity(written.len());
        for rule in written {
            // A rule whose deadline has passed leaves its slot empty.
            if rule.deadline(now).is_some_and(|deadline| deadline <= now) {
                rules.remove(&slot_of(rule));
            } else {
                rules.insert(slot_of(rule), rule);
            }
        }
        Self { rules }
    }

    /// Whether the port stays open now and after every expiring rule has lapsed.
    pub fn always_allows(&self, port: u16, protocol: Protocol, direction: Direction) -> bool {
        for rule in self.lookup(port, protocol, direction) {
            if !expires(rule) {
                return rule.action == "allow";
            }
            // An expiring allow or log hands over to the next rule once it lapses.
            if rule.action == "drop" {
                return false;
            }
        }
        false
    }

    /// Whether a rule passes the port now, or once the expiring drops ahead of it have lapsed.
    pub fn ever_allows(&self, port: u16, protocol: Protocol, direction: Direction) -> bool {
        for rule in self.lookup(port, protocol, direction) {
            if rule.action != "drop" {
                return true;
            }
            if !expires(rule) {
                return false;
            }
        }
        false
    }

    /// The rules of a port in the order the dataplane tries their slots.
    fn lookup(
        &self,
        port: u16,
        protocol: Protocol,
        direction: Direction,
    ) -> impl Iterator<Item = &'a PortPolicy> {
        let slots = [
            (port, protocol, direction),
            (port, protocol, Direction::Both),
            (port, Protocol::Any, direction),
            (port, Protocol::Any, Direction::Both),
        ];
        slots
            .into_iter()
            .filter_map(|slot| self.rules.get(&slot).copied())
    }
}

fn expires(rule: &PortPolicy) -> bool {
    rule.ttl_ms != 0 || !rule.expires_at.is_empty()
}

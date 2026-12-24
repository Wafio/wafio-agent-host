//! Protocols other than TCP and UDP: how a port rule names them, and what a default deny does with them.

/// Those the documents call by name; a rule may also give a number.
const NAMES: [(&str, u8); 10] = [
    ("icmp", 1),
    ("igmp", 2),
    ("ipip", 4),
    ("gre", 47),
    ("esp", 50),
    ("ah", 51),
    ("icmpv6", 58),
    ("vrrp", 112),
    ("sctp", 132),
    ("udplite", 136),
];

const TCP: u8 = 6;
const UDP: u8 = 17;

/// The protocol of a rule with port 0: a name, or a decimal number from 1 to 255 other than TCP and UDP.
pub fn protocol_without_ports(proto: &str) -> Option<u8> {
    if let Some((_, number)) = NAMES.iter().find(|(name, _)| *name == proto) {
        return Some(*number);
    }
    let digits = proto.bytes().all(|byte| byte.is_ascii_digit());
    let number: u8 = proto.parse().ok().filter(|_| digits)?;
    (!matches!(number, 0 | TCP | UDP)).then_some(number)
}

/// How a rule spells the protocol: its name, else the number.
pub fn protocol_name(number: u8) -> String {
    let named = NAMES.iter().find(|(_, known)| *known == number);
    named.map_or_else(|| number.to_string(), |(name, _)| (*name).to_owned())
}

/// What a default deny does with the protocols no rule names.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum OtherProtocols {
    #[default]
    Allow,
    /// Errors, neighbour discovery and ping to this host pass.
    Essential,
    Deny,
}

impl OtherProtocols {
    /// An empty text is `Allow`.
    pub fn parse(text: &str) -> Option<Self> {
        Some(match text {
            "" | "allow" => Self::Allow,
            "essential" => Self::Essential,
            "deny" => Self::Deny,
            _ => return None,
        })
    }
}

/// Who may open connections to the control plane past the egress policy.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ControlPlaneEgress {
    #[default]
    AnyProcess,
    /// Root and the users of the agents.
    AgentsOnly,
}

impl ControlPlaneEgress {
    /// An empty text is `AnyProcess`.
    pub fn parse(text: &str) -> Option<Self> {
        Some(match text {
            "" | "any_process" => Self::AnyProcess,
            "agents_only" => Self::AgentsOnly,
            _ => return None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_number_and_its_name_are_one_protocol() {
        for (name, number) in NAMES {
            assert_eq!(protocol_without_ports(name), Some(number), "{name}");
            assert_eq!(protocol_without_ports(&number.to_string()), Some(number));
            assert_eq!(protocol_name(number), name);
        }
        assert_eq!(protocol_without_ports("253"), Some(253));
        assert_eq!(protocol_name(253), "253");
        for refused in ["", "any", "tcp", "udp", "6", "17", "0", "256", "+47", "GRE"] {
            assert_eq!(protocol_without_ports(refused), None, "{refused:?}");
        }
    }

    #[test]
    fn an_unknown_choice_is_refused() {
        assert_eq!(OtherProtocols::parse(""), Some(OtherProtocols::Allow));
        assert_eq!(OtherProtocols::parse("Deny"), None);
        assert_eq!(
            ControlPlaneEgress::parse(""),
            Some(ControlPlaneEgress::AnyProcess)
        );
        assert_eq!(ControlPlaneEgress::parse("agents"), None);
    }
}

//! The checks of a whole state, in the order the control plane runs them: its first reason is ours.

use super::{
    DEFAULT_CONTROL_PLANE_PORT, DEFAULT_SSH_PORT, GuardCode, GuardFinding, HostFacts,
    coverage::{Coverage, Family, escape},
    port_table::{Direction, PortTable, Protocol},
};
use crate::firewall::{
    AllowlistEntry, DesiredState, GeoMode, PortPolicy, PortPolicyConfig,
    lists::{check_allow_nesting, check_allowlist_ports, check_block_nesting},
    normalize_country,
    protocols::{ControlPlaneEgress, OtherProtocols, protocol_without_ports},
    quoted,
};

const BROAD_BLOCK: &str = "blocking every address of a family (0.0.0.0/0 or ::/0), or half of it or more, requires a \
                           non-expiring allowlist entry of the same family for management access";

pub(super) struct Findings {
    pub refusals: Vec<GuardFinding>,
    pub warnings: Vec<GuardFinding>,
}

pub(super) fn review(state: &DesiredState, host: &HostFacts) -> Findings {
    let mut review = Review::new(state, host);
    let rules = review.port_rules();
    review.geo_names();
    review.lists();
    review.policy_choices();
    review.ingress_deny(rules.as_ref());
    review.egress_deny(rules.as_ref());
    review.blocklist();
    review.egress_blocklist();
    review.geo_allow();
    review.egress_deny_warnings(rules.as_ref());
    review.egress_wildcard_warning();
    review.other_protocol_warnings(rules.as_ref());
    review.dataplane();
    review.findings
}

struct Review<'a> {
    state: &'a DesiredState,
    host: &'a HostFacts,
    /// Both allowlist keys of the state, without the entries the agent does not write.
    allow: Vec<&'a AllowlistEntry>,
    block: Coverage,
    egress: Coverage,
    findings: Findings,
}

impl<'a> Review<'a> {
    fn new(state: &'a DesiredState, host: &'a HostFacts) -> Self {
        let scoped = state.allowlist_scoped.iter().flatten();
        let allow = state
            .allowlist
            .iter()
            .flatten()
            .chain(scoped.filter(|entry| !entry.ports.is_empty()))
            // Objects without port scopes get no entry with ports, so it cannot refuse the state either.
            .filter(|entry| entry.ports.is_empty() || host.features.allowlist_ports)
            .collect();
        let coverage =
            |list: &Option<Vec<_>>| Coverage::of(list.as_deref().unwrap_or_default(), host.now);
        Self {
            state,
            host,
            allow,
            block: coverage(&state.blocklist),
            egress: coverage(&state.egress_blocklist),
            findings: Findings {
                refusals: Vec::new(),
                warnings: Vec::new(),
            },
        }
    }

    fn refuse(&mut self, code: GuardCode, detail: impl Into<String>) {
        self.findings.refusals.push(GuardFinding::new(code, detail));
    }

    fn warn(&mut self, code: GuardCode, detail: impl Into<String>) {
        self.findings.warnings.push(GuardFinding::new(code, detail));
    }

    fn check(&mut self, result: Result<(), GuardFinding>) {
        self.findings.refusals.extend(result.err());
    }

    fn conntrack(&self) -> bool {
        self.state
            .config
            .as_ref()
            .is_some_and(|config| config.global.enable_conntrack)
    }

    fn denies(&self, default: fn(&PortPolicyConfig) -> &String) -> bool {
        self.state
            .port_policy_config
            .as_ref()
            .is_some_and(|policy| policy.enabled && default(policy) == "deny")
    }

    fn denies_egress(&self) -> bool {
        self.denies(|policy| &policy.default_egress)
    }

    /// `None` when a rule is invalid: what the others add up to is then unknown.
    fn port_rules(&mut self) -> Option<PortTable<'a>> {
        let rules = self.state.port_policies.as_deref().unwrap_or_default();
        let checked = rules.iter().try_for_each(PortPolicy::check);
        let valid = checked.is_ok();
        self.check(checked);
        valid.then(|| PortTable::new(rules, self.host.now))
    }

    fn geo_names(&mut self) {
        let state = self.state;
        if GeoMode::parse(&state.geo_mode).is_none() {
            let got = quoted(&state.geo_mode);
            self.refuse(
                GuardCode::GeoModeInvalid,
                format!("geo mode must be \"block\" or \"allow\" (got {got})"),
            );
        }
        let invalid = state
            .geo_allowed
            .iter()
            .find(|code| normalize_country(code).is_none());
        if let Some(code) = invalid {
            let got = quoted(code);
            self.refuse(
                GuardCode::GeoCountryInvalid,
                format!("country codes must be ISO 3166-1 alpha-2 (two letters) (got {got})"),
            );
        }
    }

    fn lists(&mut self) {
        let now = self.host.now;
        let ports = check_allowlist_ports(self.allow.iter().copied(), now);
        self.check(ports);
        let allow = check_allow_nesting(self.allow.iter().copied(), now);
        self.check(allow);
        let block = self.state.blocklist.as_deref().unwrap_or_default();
        self.check(check_block_nesting(block, now));
    }

    fn policy_choices(&mut self) {
        let Some(policy) = &self.state.port_policy_config else {
            return;
        };
        let modes = [
            &policy.other_protocols_ingress,
            &policy.other_protocols_egress,
        ];
        if let Some(mode) = modes
            .into_iter()
            .find(|mode| OtherProtocols::parse(mode).is_none())
        {
            let got = quoted(mode);
            self.refuse(
                GuardCode::OtherProtocolsInvalid,
                format!(
                    "other_protocols_ingress and other_protocols_egress must be allow, essential or deny (got {got})"
                ),
            );
        }
        if ControlPlaneEgress::parse(&policy.control_plane_egress).is_none() {
            let got = quoted(&policy.control_plane_egress);
            self.refuse(
                GuardCode::ControlPlaneEgressInvalid,
                format!("control_plane_egress must be any_process or agents_only (got {got})"),
            );
        }
    }

    fn ingress_deny(&mut self, rules: Option<&PortTable>) {
        if !self.denies(|policy| &policy.default_ingress) {
            return;
        }
        if !self.conntrack() {
            self.refuse(
                GuardCode::ConntrackRequired,
                "connection tracking must be enabled before ingress Deny All; replies to connections this host opens \
                 would otherwise be dropped",
            );
        }
        let Some(rules) = rules else {
            return;
        };
        let assumed = self.host.assumes_ssh_port();
        let allowed = self
            .host
            .guarded_ssh_ports()
            .iter()
            .any(|&port| rules.always_allows(port, Protocol::Tcp, Direction::Ingress));
        if !allowed {
            let hint = if assumed {
                " (no sshd listener was detected on the host, so 22/tcp is assumed)"
            } else {
                ""
            };
            let ports = self.host.ssh_port_list();
            self.refuse(
                GuardCode::SshAllowRequired,
                format!(
                    "ingress Deny All requires a non-expiring ingress ALLOW rule for the SSH port over TCP: add a \
                     permanent ingress ALLOW rule for {ports} that no other rule overrides{hint}"
                ),
            );
        } else if assumed {
            self.warn_ssh_port_assumed();
        }
    }

    fn egress_deny(&mut self, rules: Option<&PortTable>) {
        if !self.denies_egress() {
            return;
        }
        if !self.conntrack() {
            self.refuse(
                GuardCode::ConntrackRequired,
                "connection tracking must be enabled before egress Deny All; replies to inbound connections such as \
                 SSH would otherwise be dropped",
            );
        }
        let dns_open = rules.is_none_or(|rules| allows_dns(rules));
        if self.host.control_plane_unpinned && !dns_open {
            self.refuse(
                GuardCode::ControlPlaneUnpinned,
                "egress Deny All without a DNS (53/udp) ALLOW rule needs the control-plane address pinned in the \
                 dataplane first; it is not yet",
            );
        }
    }

    fn require_conntrack_for_wildcard(&mut self) {
        if !self.conntrack() {
            self.refuse(
                GuardCode::ConntrackRequired,
                "connection tracking must be enabled before blocking 0.0.0.0/0 or ::/0; replies to connections this \
                 host opens would otherwise be dropped",
            );
        }
    }

    /// A block of half a family or more that is no `/0` entry drops the replies too, so it needs the same way in.
    fn blocklist(&mut self) {
        if !self.block.wildcards.is_empty() {
            self.require_conntrack_for_wildcard();
        }
        for family in self.block.wildcards.clone() {
            self.require_escape(family, "");
        }
        for family in self.block.halves.clone() {
            let name = family.name();
            self.require_escape(
                family,
                &format!(": the blocklist covers half of {name} or more;"),
            );
        }
    }

    fn require_escape(&mut self, family: Family, why: &str) {
        if self.has_escape(family) {
            return;
        }
        let why = if why.is_empty() { ":" } else { why };
        let (name, ports) = (family.name(), self.host.ssh_port_list());
        self.refuse(
            GuardCode::WildcardBlockNeedsAllowlist,
            format!(
                "{BROAD_BLOCK}{why} add a permanent {name} allowlist entry for your management network (every port, \
                 or scoped to SSH: {ports})"
            ),
        );
    }

    fn has_escape(&mut self, family: Family) -> bool {
        let found = escape(&self.allow, family, self.host);
        if found == Some(true) {
            self.warn_ssh_port_assumed();
        }
        found.is_some()
    }

    fn warn_ssh_port_assumed(&mut self) {
        let warned = |warning: &GuardFinding| warning.code == GuardCode::SshPortAssumed;
        if !self.findings.warnings.iter().any(warned) {
            self.warn(
                GuardCode::SshPortAssumed,
                "No sshd listener was detected on the host (socket-activated sshd, dropbear or a separate PID \
                 namespace), so the lockout check guards 22/tcp. Make sure your management port is allowed.",
            );
        }
    }

    /// Only the `/0` egress entries spare the replies to inbound connections.
    fn egress_blocklist(&mut self) {
        if !self.egress.wildcards.is_empty() && self.block.wildcards.is_empty() {
            self.require_conntrack_for_wildcard();
        }
        if let Some(family) = self.egress.halves.first() {
            let name = family.name();
            self.refuse(
                GuardCode::EgressBlockTooBroad,
                format!(
                    "egress blocklist entries cover half of an address family or more; replies to inbound connections \
                     such as SSH would be dropped \u{2014} use 0.0.0.0/0 or ::/0 (replies stay open) or egress Deny \
                     All ({name})"
                ),
            );
        }
    }

    /// Allow mode drops every public source outside the listed countries. Without a config, geo filtering counts as
    /// on.
    fn geo_allow(&mut self) {
        let state = self.state;
        let global = state.config.as_ref().map(|config| &config.global);
        if GeoMode::parse(&state.geo_mode) != Some(GeoMode::Allow)
            || global.is_some_and(|global| !global.enable_geoblock)
        {
            return;
        }
        if !self.conntrack() {
            self.refuse(
                GuardCode::ConntrackRequired,
                "connection tracking must be enabled before geo allow mode; replies to connections this host opens \
                 and the sessions already open would otherwise be dropped",
            );
        }
        if state.geo_allowed.is_empty() {
            self.refuse(
                GuardCode::GeoAllowEmpty,
                "geo allow mode needs at least one allowed country; it would otherwise drop every public source",
            );
        }
        if !state.geo_allow_acknowledged {
            self.refuse(
                GuardCode::GeoAllowUnacknowledged,
                "geo allow mode drops every public source outside the allowed countries, possibly your own; confirm \
                 it (allow_acknowledged) after adding the address you administer from to the allowlist",
            );
        }
        if global.is_some_and(|global| !global.monitor_only) {
            self.geo_allow_warnings();
        }
    }

    fn geo_allow_warnings(&mut self) {
        if !self.has_escape(Family::V4) && !self.has_escape(Family::V6) {
            let ports = self.host.ssh_port_list();
            self.warn(
                GuardCode::GeoAllowNoEscape,
                format!(
                    "Geo allow mode is enforced and no permanent allowlist entry keeps SSH open (every port, or scoped \
                     to {ports}). If you administer the host from outside the allowed countries, allowlist that \
                     address first."
                ),
            );
        }
        let countries = country_list(&self.state.geo_allowed);
        self.warn(
            GuardCode::GeoAllowActive,
            format!(
                "Geo allow mode is enforced: new inbound connections from outside {countries} (and from addresses \
                 missing from the GeoIP data) are dropped. Replies to connections this host opens, TCP sessions open \
                 before the switch, allowlisted addresses (port-scoped entries on their ports only), private TCP \
                 sources (private UDP only from the subnets of the interface the firewall runs on) and the control \
                 plane stay open."
            ),
        );
    }

    fn egress_deny_warnings(&mut self, rules: Option<&PortTable>) {
        let Some(rules) = rules.filter(|_| self.denies_egress()) else {
            return;
        };
        let port = match self.host.control_plane_port {
            0 => DEFAULT_CONTROL_PLANE_PORT,
            port => port,
        };
        if self.agents_only() {
            // The agents have their pass; a rule for the port would give it to every process.
            if rules.ever_allows(port, Protocol::Tcp, Direction::Egress) {
                self.warn(
                    GuardCode::EgressControlPlaneRuleOpen,
                    format!(
                        "An outbound rule on {port}/tcp lets every program reach the control plane, so 'WAFio agents \
                         only' has no effect."
                    ),
                );
            }
        } else if !rules.always_allows(port, Protocol::Tcp, Direction::Egress) {
            self.warn(
                GuardCode::EgressControlPlaneRuleMissing,
                format!(
                    "Egress Deny All has no permanent egress ALLOW rule for the control-plane port {port}/tcp. Current \
                     agents keep their own control-plane connection open; agents with older eBPF objects refuse this \
                     policy."
                ),
            );
        }
        if !allows_dns(rules) {
            self.warn(
                GuardCode::EgressDnsRuleMissing,
                "Egress Deny All has no permanent egress ALLOW rule for DNS (53/udp): name resolution, package updates \
                 and most outbound clients stop.",
            );
        }
    }

    fn agents_only(&self) -> bool {
        self.state
            .port_policy_config
            .as_ref()
            .is_some_and(|policy| {
                ControlPlaneEgress::parse(&policy.control_plane_egress)
                    == Some(ControlPlaneEgress::AgentsOnly)
            })
    }

    /// The check cannot see tunnels, so it names them until a tunnel protocol has an allow rule.
    fn other_protocol_warnings(&mut self, rules: Option<&PortTable>) {
        let (Some(policy), Some(rules)) = (&self.state.port_policy_config, rules) else {
            return;
        };
        let sides = [
            (
                &policy.default_ingress,
                &policy.other_protocols_ingress,
                Direction::Ingress,
            ),
            (
                &policy.default_egress,
                &policy.other_protocols_egress,
                Direction::Egress,
            ),
        ];
        let (mut tunnel, mut ping4, mut ping6) = (false, false, false);
        for (default, mode, direction) in sides {
            let mode = OtherProtocols::parse(mode).unwrap_or_default();
            if !policy.enabled || default != "deny" || mode == OtherProtocols::Allow {
                continue;
            }
            let allowed = |name: &str| {
                protocol_without_ports(name).is_some_and(|number| {
                    rules.always_allows(0, Protocol::Other(number), direction)
                })
            };
            tunnel |= !["esp", "gre", "ipip"].into_iter().any(allowed);
            ping4 |= mode == OtherProtocols::Deny && !allowed("icmp");
            ping6 |= mode == OtherProtocols::Deny && !allowed("icmpv6");
        }
        if tunnel {
            self.warn(
                GuardCode::OtherProtocolsTunnel,
                "If you manage this host through an IPsec, GRE or IPIP tunnel that ends on it, first add an allow rule \
                 for the tunnel protocol (esp, gre or ipip): the default deny drops it.",
            );
        }
        let (family, add) = match (ping4, ping6) {
            (false, false) => return,
            (true, true) => ("", "icmp (icmpv6 for IPv6)"),
            (true, false) => (" over IPv4", "icmp"),
            (false, true) => (" over IPv6", "icmpv6"),
        };
        self.warn(
            GuardCode::OtherProtocolsPing,
            format!(
                "\"deny\" stops ping{family}, so monitoring that pings this host{family} fails. Add an allow rule for \
                 {add}, or choose essential."
            ),
        );
    }

    fn egress_wildcard_warning(&mut self) {
        if !self.egress.wildcards.is_empty() {
            self.warn(
                GuardCode::EgressWildcardBlock,
                "The egress blocklist covers every address of a family: every outbound connection, DNS included, is \
                 dropped. Replies to inbound connections, the control-plane connection, DHCP requests and IPv6 \
                 neighbour discovery stay open.",
            );
        }
    }

    /// Objects without the reply and control-plane exemptions would enforce these states as a lockout.
    fn dataplane(&mut self) {
        let relies_on_exemptions = self.denies_egress()
            || !self.block.wildcards.is_empty()
            || !self.egress.wildcards.is_empty();
        if relies_on_exemptions && !self.host.features.lockout_exemptions {
            self.refuse(
                GuardCode::DataplaneOutdated,
                "the attached eBPF objects predate the reply and control-plane exemptions; egress Deny All and \
                 0.0.0.0/0 or ::/0 blocklist entries need the current objects",
            );
        }
    }
}

fn allows_dns(rules: &PortTable) -> bool {
    rules.always_allows(53, Protocol::Udp, Direction::Egress)
}

/// Up to five codes, then a count.
fn country_list(codes: &[String]) -> String {
    let named: Vec<&str> = codes.iter().take(5).map(|code| code.trim()).collect();
    let named = named.join(", ");
    match codes.len().checked_sub(5) {
        None | Some(0) => named,
        Some(more) => format!("{named} and {more} more"),
    }
}

impl HostFacts {
    pub(super) fn assumes_ssh_port(&self) -> bool {
        self.ssh_ports.is_empty()
    }

    fn guarded_ssh_ports(&self) -> &[u16] {
        if self.ssh_ports.is_empty() {
            &[DEFAULT_SSH_PORT]
        } else {
            &self.ssh_ports
        }
    }

    /// `22/tcp or 2222/tcp`
    fn ssh_port_list(&self) -> String {
        let ports: Vec<String> = self
            .guarded_ssh_ports()
            .iter()
            .map(|port| format!("{port}/tcp"))
            .collect();
        ports.join(" or ")
    }
}

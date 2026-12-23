//! The policies compiled for matching: one event against all of them, without an allocation.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicU64, Ordering};

use wafio_host_model::trace::{
    Action, CommMatch, EnforcementPolicy, Severity, TraceEvent, match_terms,
};

use crate::fold;

/// The bytes of a process name the kernel keeps.
pub(crate) const COMM_LEN: usize = 15;

/// Which verdict wins when several policies match.
pub(crate) fn rank(action: Action) -> u8 {
    match action {
        Action::Kill => 3,
        Action::Alert => 2,
        Action::Simulate => 1,
        Action::Monitor => 0,
    }
}

/// The log row of a Kill policy that matched without certainty.
pub(crate) const ALERT_ONLY: &str = "alert only, no kill: the match is on a rename target, or a path or argument that is not certain";

/// How sure a match is. A Kill policy kills on a certain one only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Certainty {
    Certain,
    Uncertain,
}

/// A term of exact mode as the kernel cuts a long name; `None` when the cut falls inside a character.
pub(crate) fn cut_to_comm(term: &str) -> Option<&str> {
    term.get(..COMM_LEN).filter(|cut| cut.len() < term.len())
}

/// One policy with its criteria parsed.
pub(crate) struct Rule {
    policy: EnforcementPolicy,
    hits: AtomicU64,
    action: Action,
    min_severity: Severity,
    comm: Option<Vec<String>>,
    comm_match: CommMatch,
    files: Option<Vec<String>>,
    ports: Option<Vec<u16>>,
    /// Set but no IPv4 address: the policy matches nothing.
    address: Option<Option<Ipv4Addr>>,
}

impl Rule {
    fn new(policy: EnforcementPolicy) -> Self {
        let terms = |list: &str| (!list.is_empty()).then(|| match_terms(list));
        Self {
            hits: AtomicU64::new(policy.hit_count),
            action: policy.parsed_action(),
            min_severity: policy.parsed_min_severity(),
            comm: terms(&policy.match_comm),
            comm_match: policy.comm_match(),
            files: terms(&policy.match_filename),
            ports: (!policy.match_dest_port.is_empty()).then(|| policy.destination_ports()),
            address: (!policy.match_dest_ip.trim().is_empty()).then(|| policy.destination_ip()),
            policy,
        }
    }

    pub(crate) fn id(&self) -> u32 {
        self.policy.id
    }

    /// The policy as it was installed; `hit_count` is the one it came with.
    pub(crate) fn policy(&self) -> &EnforcementPolicy {
        &self.policy
    }

    pub(crate) fn hits(&self) -> u64 {
        self.hits.load(Ordering::Relaxed)
    }

    pub(crate) fn count_hit(&self) {
        self.hits.fetch_add(1, Ordering::Relaxed);
    }

    fn matches(&self, event: &TraceEvent) -> Option<Certainty> {
        let kinds = &self.policy.event_types;
        let others = (kinds.is_empty() || kinds.iter().any(|k| k.eq_ignore_ascii_case(event.name)))
            && event.severity >= self.min_severity
            && self
                .comm
                .as_ref()
                .is_none_or(|terms| self.runs(terms, event))
            && self.policy.match_uid.is_none_or(|uid| uid == event.uid)
            && self
                .ports
                .as_ref()
                .is_none_or(|ports| ports.contains(&event.port))
            && self
                .address
                .is_none_or(|wanted| wanted.is_some_and(|ip| destination(event) == Some(ip)));
        if !others {
            return None;
        }
        (self.files.as_ref()).map_or(Some(Certainty::Certain), |terms| touches(terms, event))
    }

    /// Before an exec the process still has the name of its caller, so the file to be run counts too.
    fn runs(&self, terms: &[String], event: &TraceEvent) -> bool {
        let exec = event.name.eq_ignore_ascii_case("execve")
            || event.name.eq_ignore_ascii_case("execveat");
        let program = (exec && !event.filename.is_empty()).then(|| base_name(&event.filename));
        terms.iter().any(|term| {
            self.names(term, &event.comm) || program.is_some_and(|name| self.names(term, name))
        })
    }

    fn names(&self, term: &str, name: &str) -> bool {
        match self.comm_match {
            CommMatch::Exact => {
                fold::equals(name, term)
                    || cut_to_comm(term).is_some_and(|cut| fold::equals(name, cut))
            }
            CommMatch::Word => fold::contains_word(name, term),
            CommMatch::Substring => fold::contains(name, term),
        }
    }
}

/// A rename counts at both of its paths: moving a file into a watched directory creates it there. The new name alone is
/// not certain: the rename may only replace a watched file, as a password tool does.
fn touches(terms: &[String], event: &TraceEvent) -> Option<Certainty> {
    let watched = |path: &str| terms.iter().any(|term| fold::contains(path, term));
    if watched(&event.filename) {
        Some(Certainty::Certain)
    } else if event.name.eq_ignore_ascii_case("rename") && watched(&event.args) {
        Some(Certainty::Uncertain)
    } else {
        None
    }
}

fn base_name(path: &str) -> &str {
    let path = path.trim_end_matches('/');
    path.rsplit('/')
        .next()
        .filter(|name| !name.is_empty())
        .unwrap_or("/")
}

/// The peer of a `connect` or `sendto`; `bind` carries a local address and never matches.
fn destination(event: &TraceEvent) -> Option<Ipv4Addr> {
    let sends =
        event.name.eq_ignore_ascii_case("connect") || event.name.eq_ignore_ascii_case("sendto");
    match event.address.filter(|_| sends)?.to_canonical() {
        IpAddr::V4(address) => Some(address),
        IpAddr::V6(_) => None,
    }
}

/// What the policies say about one event. `rule` is `None` when none of them raises the event's own action.
pub(crate) struct Verdict<'a> {
    pub action: Action,
    pub rule: Option<&'a Rule>,
    /// The rule is a Kill policy that only alerts for this event.
    pub alert_only: bool,
}

/// The rules in the order they are tried: by ascending policy id, so the lowest id wins among equals.
#[derive(Default)]
pub(crate) struct Matcher {
    rules: Vec<Rule>,
}

impl Matcher {
    /// `policies` are in ascending order of their ids.
    pub(crate) fn new(policies: Vec<EnforcementPolicy>) -> Self {
        Self {
            rules: policies.into_iter().map(Rule::new).collect(),
        }
    }

    pub(crate) fn rules(&self) -> &[Rule] {
        &self.rules
    }

    pub(crate) fn rule(&self, id: u32) -> Option<&Rule> {
        let index = self.rules.binary_search_by_key(&id, Rule::id).ok()?;
        self.rules.get(index)
    }

    /// Counts a hit on every policy that matches, but the one the kernel already counted.
    pub(crate) fn evaluate(&self, event: &TraceEvent) -> Verdict<'_> {
        let mut verdict = Verdict {
            action: event.action,
            rule: None,
            alert_only: false,
        };
        for rule in &self.rules {
            let counted = event.action != Action::Monitor && rule.id() == event.policy_id;
            if !rule.policy.enabled || counted {
                continue;
            }
            let Some(certainty) = rule.matches(event) else {
                continue;
            };
            rule.count_hit();
            let alert_only = certainty == Certainty::Uncertain && rule.action == Action::Kill;
            let action = if alert_only {
                Action::Alert
            } else {
                rule.action
            };
            if rank(action) > rank(verdict.action) {
                verdict = Verdict {
                    action,
                    rule: Some(rule),
                    alert_only,
                };
            }
        }
        verdict
    }
}

#[cfg(test)]
mod tests;

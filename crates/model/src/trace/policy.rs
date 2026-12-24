//! A runtime policy: which events it matches and what it does to their process.

mod check;
mod narrowing;

use std::net::{IpAddr, Ipv4Addr};

use serde::{Deserialize, Serialize};

use super::{Action, Severity};
use crate::wire;

pub use check::{PolicyError, check_policy};
pub(super) use check::{check_event_types, check_min_severity};
pub use narrowing::match_terms;

/// How a term of `match_comm` compares with the process name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommMatch {
    Exact,
    /// Delimited by a character that is no letter: `python` matches `python3`, `nc` does not match `runc`.
    Word,
    Substring,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct EnforcementPolicy {
    pub id: u32,
    pub name: String,
    pub description: String,
    pub enabled: bool,
    /// Names of event kinds; empty matches any.
    #[serde(deserialize_with = "wire::null_as_default")]
    pub event_types: Vec<String>,
    pub min_severity: String,
    /// Terms separated by commas, as in the other `match_` texts; empty matches any.
    pub match_comm: String,
    pub match_comm_mode: String,
    pub match_filename: String,
    pub match_uid: Option<u32>,
    pub match_dest_port: String,
    /// One IPv4 address.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub match_dest_ip: String,
    pub action: String,
    /// The operator confirmed a kill that no `match_` field narrows.
    #[serde(skip_serializing_if = "wire::is_empty")]
    pub kill_acknowledged: bool,
    /// `standard` or `full`; any other text is standard.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub enforcement_coverage: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub mitre_technique_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub mitre_technique_name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub mitre_tactic: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub severity: String,
    #[serde(
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "wire::null_as_default"
    )]
    pub tags: Vec<String>,
    /// The kernel enforces the policy now.
    pub kernel_enforce: bool,
    /// The operator asked the kernel to enforce it.
    pub kernel_enforce_requested: bool,
    /// The kernel cannot evaluate the policy, so the agent does.
    pub auto_downgraded: bool,
    /// `kernel`, `userspace` or `downgraded`.
    pub enforcement_mode: String,
    pub created_at: String,
    pub updated_at: String,
    pub hit_count: u64,
}

impl EnforcementPolicy {
    pub fn parsed_action(&self) -> Action {
        Action::from_policy_text(&self.action)
    }

    /// An empty or unknown text is `Info`.
    pub fn parsed_min_severity(&self) -> Severity {
        Severity::from_name(&self.min_severity).unwrap_or_default()
    }

    /// The policy also matches the calls and the other names of a file that standard coverage leaves out.
    pub fn has_full_coverage(&self) -> bool {
        self.enforcement_coverage == "full"
    }

    /// An empty mode is what policies older than the field meant: substring.
    pub fn comm_match(&self) -> CommMatch {
        match self.match_comm_mode.as_str() {
            "exact" => CommMatch::Exact,
            "word" => CommMatch::Word,
            _ => CommMatch::Substring,
        }
    }

    /// The ports of `match_dest_port`. A term that is no port is left out, so a criterion can be set and name none.
    pub fn destination_ports(&self) -> Vec<u16> {
        self.match_dest_port
            .split(',')
            .filter_map(parse_port)
            .collect()
    }

    /// The address of `match_dest_ip`, an IPv4-mapped one as IPv4; `None` also for a text that is no such address.
    pub fn destination_ip(&self) -> Option<Ipv4Addr> {
        match self.match_dest_ip.trim().parse().ok()? {
            IpAddr::V4(address) => Some(address),
            IpAddr::V6(address) => address.to_ipv4_mapped(),
        }
    }

    /// Sets the fields that say whether the kernel or the agent enforces the policy.
    pub fn resolve_enforcement_mode(&mut self) {
        self.kernel_enforce_requested = self.kernel_enforce;
        // Older control planes send `block`, which the agent carries out as an alert.
        if self.action.eq_ignore_ascii_case("block") {
            self.action = Action::Alert.name().into();
        }
        // The kernel matches an event kind and a severity only, and it has no dry run.
        self.auto_downgraded = self.kernel_enforce
            && (self.parsed_action() == Action::Simulate || self.has_criteria());
        self.kernel_enforce &= !self.auto_downgraded;
        let mode = match (self.kernel_enforce, self.auto_downgraded) {
            (true, _) => "kernel",
            (false, true) => "downgraded",
            (false, false) => "userspace",
        };
        self.enforcement_mode = mode.into();
    }

    fn has_criteria(&self) -> bool {
        self.match_uid.is_some()
            || [
                &self.match_comm,
                &self.match_filename,
                &self.match_dest_port,
                &self.match_dest_ip,
            ]
            .iter()
            .any(|text| !text.is_empty())
    }
}

/// One term of `match_dest_port`.
fn parse_port(term: &str) -> Option<u16> {
    let term = term.trim();
    // `parse` alone would take "+80".
    if !term.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    term.parse().ok().filter(|port| *port != 0)
}

#[cfg(test)]
mod tests;

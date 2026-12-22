//! A runtime policy: which events it matches and what it does to their process.

#![allow(
    unused_variables,
    dead_code,
    reason = "stub: remove with the first real body"
)]

use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::{Action, Severity};
use crate::wire;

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

#[derive(Clone, Debug, PartialEq, Eq, Error)]
#[error("{0}")]
pub struct PolicyError(pub String);

impl EnforcementPolicy {
    pub fn parsed_action(&self) -> Action {
        Action::from_policy_text(&self.action)
    }

    /// An empty or unknown text is `Info`.
    pub fn parsed_min_severity(&self) -> Severity {
        Severity::from_name(&self.min_severity).unwrap_or_default()
    }

    /// An empty mode is what policies older than the field meant: substring.
    pub fn comm_match(&self) -> CommMatch {
        todo!()
    }

    pub fn destination_ports(&self) -> Vec<u16> {
        todo!()
    }

    pub fn destination_ip(&self) -> Option<Ipv4Addr> {
        todo!()
    }

    /// Whether a `match_` field selects some processes instead of nearly all of them.
    pub fn narrows(&self) -> bool {
        todo!()
    }

    /// Turns a kill that hits nearly every process, and that nobody confirmed, into an alert. `true` when it did.
    pub fn downgrade_unacknowledged_kill(&mut self) -> bool {
        todo!()
    }

    /// Sets the fields that say whether the kernel or the agent enforces the policy.
    pub fn resolve_enforcement_mode(&mut self) {
        todo!()
    }
}

/// Refuses a value whose fallback would widen the policy.
pub fn check_policy(policy: &EnforcementPolicy) -> Result<(), PolicyError> {
    todo!()
}

/// The terms of a comma-separated criterion, trimmed and in lower case.
pub fn match_terms(list: &str) -> Vec<String> {
    todo!()
}

//! The checks a policy passes before it is loaded: a typo must not make a rule match more.

use thiserror::Error;

use super::{EnforcementPolicy, narrowing::MIN_TERM_CHARS, parse_port};
use crate::trace::{Action, Severity, kind::kind_named};

/// The reason, as the control plane reads it in a refused bundle.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
#[error("{0}")]
pub struct PolicyError(pub String);

/// What a policy may name as its action.
const ACTIONS: [&str; 9] = [
    "", "monitor", "alert", "kill", "simulate", "dryrun", "dry-run", "shadow", "block",
];

/// Refuses a value whose fallback would widen the policy. Ids and duplicates are the concern of the list's owner.
pub fn check_policy(policy: &EnforcementPolicy) -> Result<(), PolicyError> {
    if policy.name.trim().is_empty() {
        return refuse("policy name is required");
    }
    if !policy.match_dest_ip.trim().is_empty() && policy.destination_ip().is_none() {
        return refuse(
            "match_dest_ip must be a single IPv4 address (the kernel connect blocklist is IPv4-only)",
        );
    }
    if !ACTIONS
        .iter()
        .any(|action| policy.action.eq_ignore_ascii_case(action))
    {
        return refuse("unsupported enforcement action");
    }
    check_min_severity(&policy.min_severity)?;
    check_event_types(&policy.event_types)?;
    if !policy.match_dest_port.is_empty()
        && policy
            .match_dest_port
            .split(',')
            .any(|term| parse_port(term).is_none())
    {
        return refuse("destination port must be in 1..65535");
    }
    if !matches!(
        policy.match_comm_mode.as_str(),
        "" | "exact" | "word" | "substring"
    ) {
        return refuse("match_comm_mode must be exact, word or substring");
    }
    if policy.parsed_action() == Action::Kill && !policy.kill_acknowledged && !policy.narrows() {
        return Err(PolicyError(format!(
            "kill policy matches every process for its event types (UID 0, a \"/\" path, bare system directories \
             such as /usr/ or /tmp/ and terms shorter than {MIN_TERM_CHARS} characters do not narrow it); add a \
             narrower match_comm, match_filename, match_uid, match_dest_port or match_dest_ip, or set kill_acknowledged"
        )));
    }
    Ok(())
}

pub(in crate::trace) fn check_min_severity(name: &str) -> Result<(), PolicyError> {
    if !name.is_empty() && Severity::from_name(name).is_none() {
        return refuse("unsupported minimum severity");
    }
    Ok(())
}

pub(in crate::trace) fn check_event_types(names: &[String]) -> Result<(), PolicyError> {
    match names.iter().find(|name| kind_named(name).is_none()) {
        Some(name) => Err(PolicyError(format!(
            "unsupported trace event type {name:?}"
        ))),
        None => Ok(()),
    }
}

fn refuse(reason: &str) -> Result<(), PolicyError> {
    Err(PolicyError(reason.into()))
}

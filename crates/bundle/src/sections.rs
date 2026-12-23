//! Splits a bundle into its sections and checks each one before anything is applied.

use std::collections::{BTreeMap, HashSet};

use serde::{Deserialize, de};
use serde_json::value::RawValue;
use tracing::warn;
use wafio_host_model::{
    Refusal,
    firewall::DesiredState,
    trace::{EnforcementPolicy, check_policy},
};

const POLICIES: &str = "trace_policies";
const STATE: &str = "ebpf_state";

/// The top-level keys of a bundle, each with its text as sent.
pub(crate) type Sections<'a> = BTreeMap<String, &'a RawValue>;

pub(crate) struct Checked<'a> {
    pub policies: Option<Vec<EnforcementPolicy>>,
    /// The firewall state, parsed and as sent.
    pub state: Option<(DesiredState, &'a str)>,
}

pub(crate) fn split(body: &[u8]) -> Result<Sections<'_>, Refusal> {
    let sections: Option<Sections> = serde_json::from_slice(body).map_err(undecodable)?;
    Ok(sections.unwrap_or_default())
}

pub(crate) fn check<'a>(sections: &Sections<'a>) -> Result<Checked<'a>, Refusal> {
    if sections.is_empty() {
        return Err(refused("empty host bundle"));
    }
    let unknown = |kind: &&String| !matches!(kind.as_str(), POLICIES | STATE);
    if let Some(kind) = sections.keys().find(unknown) {
        let reason = format!("unsupported host bundle section {kind:?}");
        return Err(Refusal::Bundle(reason));
    }
    let policies = sections
        .get(POLICIES)
        .map(|raw| parse_policies(raw.get()))
        .transpose()?;
    let state = sections
        .get(STATE)
        .map(|raw| parse_state(raw.get()).map(|parsed| (parsed, raw.get())))
        .transpose()?;
    Ok(Checked { policies, state })
}

/// The `ebpf_state` section. What needs the running host is checked by the firewall.
pub(crate) fn parse_state(text: &str) -> Result<DesiredState, Refusal> {
    if text == "null" {
        return Err(refused("ebpf_state must be an object"));
    }
    let invalid = |reason: String| Refusal::State { code: None, reason };
    let mut state: DesiredState = object(text).map_err(|error| invalid(error.to_string()))?;
    if let Some(config) = &mut state.config
        && config.port_scan.normalize()
    {
        let limit = config.port_scan.max_unique_ports;
        warn!(
            "[ebpf-grpc] port-scan threshold above {limit} unique ports lowered to {limit} and set to log only (the \
             dataplane tracks at most {limit} ports and only ever logged such a threshold)"
        );
    }
    if let Some(config) = &state.trace_config {
        config.check().map_err(|error| invalid(error.0))?;
    }
    Ok(state)
}

fn parse_policies(text: &str) -> Result<Vec<EnforcementPolicy>, Refusal> {
    if text == "null" {
        return Err(refused("trace_policies must be an array"));
    }
    let entries: Vec<&RawValue> = serde_json::from_str(text).map_err(undecodable)?;
    let mut policies = entries
        .into_iter()
        .map(|entry| object::<EnforcementPolicy>(entry.get()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(undecodable)?;
    for policy in &mut policies {
        if policy.downgrade_unacknowledged_kill() {
            warn!(
                "[ebpf-grpc] trace policy id={} {:?}: kill without narrowing match (UID 0, \"/\", bare system \
                 directories and terms under 3 characters do not narrow) and without kill_acknowledged; applied as \
                 alert",
                policy.id, policy.name
            );
        }
    }
    let mut ids = HashSet::new();
    for policy in &policies {
        check_policy(policy).map_err(|error| Refusal::Bundle(error.0))?;
        if policy.id == 0 || !ids.insert(policy.id) {
            return Err(refused("invalid or duplicate policy identity"));
        }
    }
    Ok(policies)
}

/// serde alone would also read a struct from an array, by position.
fn object<'a, T: Deserialize<'a>>(text: &'a str) -> serde_json::Result<T> {
    if !text.starts_with('{') {
        return Err(de::Error::custom("not a JSON object"));
    }
    serde_json::from_str(text)
}

fn refused(reason: &str) -> Refusal {
    Refusal::Bundle(reason.to_owned())
}

fn undecodable(error: serde_json::Error) -> Refusal {
    Refusal::Bundle(error.to_string())
}

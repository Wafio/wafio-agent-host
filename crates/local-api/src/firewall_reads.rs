//! The GET routes under `/api/ebpf/` that read the firewall.

use hyper::StatusCode;
use serde::Serialize;
use serde_json::{Value, json};

use crate::{
    response::Answer,
    router::Call,
    sources::{HostFirewall, Read},
};

const LIST_ENTRIES: usize = 1000;
const TABLE_ROWS: usize = 100;
const EVENTS: usize = 100;
const PORT_POLICIES: usize = 4096;
/// What a `limit` below one reads of the port policies.
const PORT_POLICIES_UNBOUNDED: usize = 500;

fn read<T>(result: Read<T>) -> Result<T, Answer> {
    result.map_err(|error| Answer::error(StatusCode::INTERNAL_SERVER_ERROR, error))
}

fn answer<T: Serialize>(result: Read<T>) -> Result<Answer, Answer> {
    Ok(Answer::ok(&read(result)?))
}

/// `{<key>: rows, "count": n}`.
pub(crate) fn counted<T: Serialize>(key: &str, rows: &[T]) -> Value {
    json!({ (key): rows, "count": rows.len() })
}

fn list<T: Serialize>(key: &str, rows: Read<Vec<T>>) -> Result<Answer, Answer> {
    Ok(Answer::ok(&counted(key, &read(rows)?)))
}

/// A firewall that never started has the status of one that does not run.
pub(crate) fn status<F: HostFirewall>(firewall: Option<&F>) -> Answer {
    Answer::ok(&firewall.map(F::status).unwrap_or_default())
}

pub(crate) fn metrics<F: HostFirewall>(firewall: &F, _: &Call<'_>) -> Result<Answer, Answer> {
    answer(firewall.metrics())
}

pub(crate) fn config<F: HostFirewall>(firewall: &F, _: &Call<'_>) -> Result<Answer, Answer> {
    answer(firewall.config())
}

pub(crate) fn blocklist<F: HostFirewall>(firewall: &F, call: &Call<'_>) -> Result<Answer, Answer> {
    let limit = call.query.limit(LIST_ENTRIES);
    list("entries", firewall.blocklist(limit))
}

pub(crate) fn allowlist<F: HostFirewall>(firewall: &F, call: &Call<'_>) -> Result<Answer, Answer> {
    let limit = call.query.limit(LIST_ENTRIES);
    list("entries", firewall.allowlist(limit))
}

pub(crate) fn egress_blocklist<F: HostFirewall>(
    firewall: &F,
    call: &Call<'_>,
) -> Result<Answer, Answer> {
    let limit = call.query.limit(LIST_ENTRIES);
    list("entries", firewall.egress_blocklist(limit))
}

pub(crate) fn connections<F: HostFirewall>(
    firewall: &F,
    call: &Call<'_>,
) -> Result<Answer, Answer> {
    let limit = call.query.limit(TABLE_ROWS);
    list("connections", firewall.connections(limit))
}

pub(crate) fn bandwidth<F: HostFirewall>(firewall: &F, call: &Call<'_>) -> Result<Answer, Answer> {
    let limit = call.query.limit(TABLE_ROWS);
    list("entries", firewall.bandwidth(limit))
}

/// Newest first.
pub(crate) fn events<F: HostFirewall>(firewall: &F, call: &Call<'_>) -> Result<Answer, Answer> {
    let page = firewall.events(None, call.query.limit(EVENTS));
    let newest_first: Vec<_> = page.records.iter().rev().map(AsRef::as_ref).collect();
    Ok(Answer::ok(&counted("events", &newest_first)))
}

pub(crate) fn countries<F: HostFirewall>(firewall: &F, _: &Call<'_>) -> Result<Answer, Answer> {
    let policy = read(firewall.geo_policy())?;
    Ok(Answer::ok(&json!({
        "countries": policy.blocked,
        "count": policy.blocked.len(),
        "mode": policy.mode.as_str(),
        "allowed_countries": policy.allowed,
    })))
}

pub(crate) fn port_policies<F: HostFirewall>(
    firewall: &F,
    call: &Call<'_>,
) -> Result<Answer, Answer> {
    let snapshot = read(firewall.port_policies())?;
    let limit = match call.query.number("limit") {
        None => PORT_POLICIES,
        Some(limit) => usize::try_from(limit)
            .ok()
            .filter(|&limit| limit > 0)
            .unwrap_or(PORT_POLICIES_UNBOUNDED),
    };
    let mut policies = snapshot.policies;
    policies.truncate(limit);
    Ok(Answer::ok(&json!({
        "policies": policies,
        "count": policies.len(),
        "config": snapshot.config,
    })))
}

pub(crate) fn port_policy_config<F: HostFirewall>(
    firewall: &F,
    _: &Call<'_>,
) -> Result<Answer, Answer> {
    answer(firewall.port_policy_config())
}

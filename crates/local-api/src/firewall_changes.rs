//! The POST, PUT and DELETE routes under `/api/ebpf/` that change the firewall.

use std::net::{Ipv4Addr, Ipv6Addr};

use hyper::StatusCode;
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};
use wafio_host_firewall::LocalError;
use wafio_host_model::{
    firewall::{
        CountryEntry, FullConfig, GuardCode, IpEntry, ListChange, ListOutcome, PortPolicy,
        PortPolicyConfig, PortPolicyKey,
    },
    ip::IpPrefix,
};

use crate::{
    request::{from_object, object},
    response::Answer,
    router::{Call, running},
    sources::HostFirewall,
};

/// The origin of the entries the WAF agent jails; they go to a map no policy push clears.
const JAIL: &str = "jail";

#[derive(Default, Deserialize)]
#[serde(default)]
struct Entries {
    entries: Option<Vec<IpEntry>>,
    origin: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Countries {
    countries: Option<Vec<CountryEntry>>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Removal {
    port: u16,
    proto: String,
    direction: String,
}

fn bad_request(message: String) -> Answer {
    Answer::error(StatusCode::BAD_REQUEST, message)
}

fn server_error(message: String) -> Answer {
    Answer::error(StatusCode::INTERNAL_SERVER_ERROR, message)
}

fn batch_failed(message: String) -> Answer {
    Answer::coded(StatusCode::CONFLICT, message, "PORT_POLICY_BATCH_FAILED")
}

/// The answer to a refused change. `invalid` answers a value the dataplane cannot take.
fn refused(error: LocalError, invalid: fn(String) -> Answer) -> Answer {
    match error {
        LocalError::Refused(finding) => {
            let status = if finding.code == GuardCode::AllowlistPortsUnsupported {
                StatusCode::CONFLICT
            } else {
                StatusCode::BAD_REQUEST
            };
            Answer::coded(status, finding.detail, finding.code.as_str())
        }
        LocalError::Invalid(message) => invalid(message),
        LocalError::LocalAddress(message) => local_address(&message),
        LocalError::GeoAllowActive => Answer::coded(
            StatusCode::CONFLICT,
            error.to_string(),
            "GEO_ALLOW_MODE_ACTIVE",
        ),
        LocalError::Map(cause) => {
            tracing::warn!("local API: firewall change: {cause}");
            server_error("could not read firewall state for lockout validation".to_owned())
        }
    }
}

fn local_address(message: &str) -> Answer {
    Answer::coded(StatusCode::BAD_REQUEST, message, "BLOCKLIST_LOCAL_ADDRESS")
}

fn change<F: HostFirewall>(
    firewall: &F,
    change: ListChange,
    invalid: fn(String) -> Answer,
) -> Result<ListOutcome, Answer> {
    firewall
        .change(change)
        .map_err(|error| refused(error, invalid))
}

fn decode<T: DeserializeOwned>(body: &[u8], prefix: &str) -> Result<T, Answer> {
    object(body).map_err(|error| bad_request(format!("{prefix}: {error}")))
}

fn entries(body: &[u8]) -> Result<Entries, Answer> {
    decode(body, "invalid request body")
}

fn ok() -> Answer {
    Answer::ok(&json!({ "status": "ok" }))
}

/// A count under `key`, with the entries that failed.
fn outcome_body(mut body: Value, errors: Vec<String>) -> Value {
    if !errors.is_empty() {
        body["errors"] = errors.into();
    }
    body
}

/// `{"added": n}`; `full` is the status when a map refused an entry for want of room.
fn added(outcome: ListOutcome, full: StatusCode) -> Answer {
    let mut body = outcome_body(json!({ "added": outcome.done }), outcome.errors);
    if !outcome.full {
        return Answer::ok(&body);
    }
    body["code"] = "IP_LIST_FULL".into();
    Answer::json(full, &body)
}

/// The message of a `<entry>: <message>` text.
fn without_entry(error: &str) -> String {
    let message = error.split_once(": ").map_or(error, |(_, message)| message);
    message.to_owned()
}

/// Whether an entry names or covers loopback or the unspecified address. A `/0` is the wildcard the lockout check
/// judges.
pub(crate) fn names_this_host(entry: &str) -> bool {
    let Ok(prefixes) = IpPrefix::cover(entry) else {
        return false;
    };
    let loopback = [
        IpPrefix::new(Ipv4Addr::new(127, 0, 0, 0).into(), 8),
        IpPrefix::new(Ipv6Addr::LOCALHOST.into(), 128),
    ];
    prefixes.iter().any(|prefix| {
        prefix.length() > 0
            && (prefix.address().is_unspecified()
                || loopback
                    .iter()
                    .flatten()
                    .any(|local| local.contains(prefix) || prefix.contains(local)))
    })
}

/// Refuses an entry for this host before it asks whether the dataplane runs.
pub(crate) fn add_blocked<F: HostFirewall>(
    firewall: Option<&F>,
    body: &[u8],
) -> Result<Answer, Answer> {
    let request = entries(body)?;
    let list = request.entries.unwrap_or_default();
    if list.iter().any(|entry| names_this_host(&entry.ip)) {
        return Err(local_address(
            "loopback and unspecified addresses cannot be blocked",
        ));
    }
    let firewall = running(firewall)?;
    let jail = request.origin.as_deref() == Some(JAIL);
    let (wanted, full) = if jail {
        // The WAF agent tells a full jail by the status.
        (ListChange::Jail(list), StatusCode::CONFLICT)
    } else {
        (ListChange::AddBlocked(list), StatusCode::OK)
    };
    Ok(added(change(firewall, wanted, bad_request)?, full))
}

pub(crate) fn add_allowed<F: HostFirewall>(
    firewall: &F,
    call: &Call<'_>,
) -> Result<Answer, Answer> {
    let list = entries(call.body)?.entries.unwrap_or_default();
    let outcome = change(firewall, ListChange::AddAllowed(list), bad_request)?;
    Ok(added(outcome, StatusCode::OK))
}

fn remove<F: HostFirewall>(
    firewall: &F,
    body: &[u8],
    wanted: fn(Vec<IpEntry>) -> ListChange,
) -> Result<Answer, Answer> {
    let list = entries(body)?.entries.unwrap_or_default();
    let outcome = change(firewall, wanted(list), bad_request)?;
    Ok(Answer::ok(&json!({ "removed": outcome.done })))
}

pub(crate) fn remove_blocked<F: HostFirewall>(
    firewall: &F,
    call: &Call<'_>,
) -> Result<Answer, Answer> {
    remove(firewall, call.body, ListChange::RemoveBlocked)
}

pub(crate) fn remove_allowed<F: HostFirewall>(
    firewall: &F,
    call: &Call<'_>,
) -> Result<Answer, Answer> {
    remove(firewall, call.body, ListChange::RemoveAllowed)
}

pub(crate) fn set_config<F: HostFirewall>(firewall: &F, call: &Call<'_>) -> Result<Answer, Answer> {
    let config: FullConfig = decode(call.body, "invalid request body")?;
    change(firewall, ListChange::SetConfig(config), server_error)?;
    Ok(ok())
}

pub(crate) fn set_countries<F: HostFirewall>(
    firewall: &F,
    call: &Call<'_>,
) -> Result<Answer, Answer> {
    let request: Countries = decode(call.body, "invalid request body")?;
    let countries = request.countries.unwrap_or_default();
    let outcome = change(firewall, ListChange::SetCountries(countries), bad_request)?;
    let body = outcome_body(json!({ "status": "ok" }), outcome.errors);
    Ok(Answer::ok(&body))
}

/// One rule, an array of rules, or `{"policies": [...]}`; none for an empty body.
fn rules_of(body: &[u8]) -> Result<Vec<PortPolicy>, String> {
    let body = body.trim_ascii();
    match body.first() {
        None => return Ok(Vec::new()),
        Some(b'[' | b'{') => {}
        Some(_) => return Err("body is not valid JSON (expected object or array)".to_owned()),
    }
    let list = match serde_json::from_slice(body).map_err(|error| error.to_string())? {
        Value::Array(list) => list,
        mut value => match value.get_mut("policies").map(Value::take) {
            Some(Value::Array(list)) if !list.is_empty() => list,
            _ => vec![value],
        },
    };
    list.into_iter().map(from_object).collect()
}

/// Fills what a rule may leave out.
fn with_defaults(mut rule: PortPolicy) -> PortPolicy {
    for (field, default) in [
        (&mut rule.proto, "tcp"),
        (&mut rule.direction, "ingress"),
        (&mut rule.action, "drop"),
    ] {
        if field.is_empty() {
            default.clone_into(field);
        }
    }
    rule
}

/// The rules with a port are applied together or not at all.
pub(crate) fn add_port_policies<F: HostFirewall>(
    firewall: &F,
    call: &Call<'_>,
) -> Result<Answer, Answer> {
    let rules =
        rules_of(call.body).map_err(|error| bad_request(format!("invalid body: {error}")))?;
    if rules.is_empty() {
        return Err(bad_request(
            "body must contain a port policy (single object, array, or {\"policies\":[...]})"
                .to_owned(),
        ));
    }
    let mut errors = Vec::new();
    let valid: Vec<PortPolicy> = rules
        .into_iter()
        .filter_map(|rule| {
            if rule.port == 0 {
                errors.push("port is required".to_owned());
                return None;
            }
            Some(with_defaults(rule))
        })
        .collect();
    let added = if valid.is_empty() {
        0
    } else {
        change(
            firewall,
            ListChange::UpsertPortPolicies(valid),
            batch_failed,
        )?
        .done
    };
    let body = outcome_body(json!({ "status": "ok", "added": added }), errors);
    Ok(Answer::ok(&body))
}

/// The rule to remove, from the JSON body, with the query for what it leaves out.
fn removal_of(call: &Call<'_>) -> Result<PortPolicyKey, Answer> {
    let mut removal = match call.body.trim_ascii() {
        [] => Removal::default(),
        body => decode(body, "invalid body")?,
    };
    if removal.port == 0 {
        let port = call.query.number("port");
        removal.port = port.and_then(|port| u16::try_from(port).ok()).unwrap_or(0);
    }
    for (field, key) in [
        (&mut removal.proto, "proto"),
        (&mut removal.direction, "direction"),
    ] {
        if field.is_empty() {
            *field = call.query.get(key).into_owned();
        }
    }
    if removal.port == 0 {
        return Err(bad_request(
            "port is required (via JSON body or ?port=<n>)".to_owned(),
        ));
    }
    let rule = with_defaults(PortPolicy {
        port: removal.port,
        proto: removal.proto,
        direction: removal.direction,
        ..PortPolicy::default()
    });
    Ok(PortPolicyKey {
        port: rule.port,
        proto: rule.proto,
        direction: rule.direction,
    })
}

pub(crate) fn remove_port_policy<F: HostFirewall>(
    firewall: &F,
    call: &Call<'_>,
) -> Result<Answer, Answer> {
    let key = removal_of(call)?;
    let body = json!({
        "status": "ok",
        "removed": 1,
        "port": key.port,
        "proto": key.proto,
        "direction": key.direction,
    });
    let outcome = change(firewall, ListChange::RemovePortPolicy(key), bad_request)?;
    match outcome.errors.first() {
        Some(error) => Err(server_error(without_entry(error))),
        None => Ok(Answer::ok(&body)),
    }
}

pub(crate) fn set_port_policy_config<F: HostFirewall>(
    firewall: &F,
    call: &Call<'_>,
) -> Result<Answer, Answer> {
    let policy: PortPolicyConfig = decode(call.body, "invalid body")?;
    change(
        firewall,
        ListChange::SetPortPolicyConfig(policy),
        server_error,
    )?;
    Ok(ok())
}

pub(crate) fn add_egress_blocked<F: HostFirewall>(
    firewall: &F,
    call: &Call<'_>,
) -> Result<Answer, Answer> {
    let entry: IpEntry = decode(call.body, "invalid body")?;
    if entry.ip.is_empty() {
        return Err(bad_request("ip is required".to_owned()));
    }
    let entry = IpEntry {
        ports: Vec::new(),
        ..entry
    };
    let outcome = change(
        firewall,
        ListChange::AddEgressBlocked(vec![entry]),
        bad_request,
    )?;
    match outcome.errors.first() {
        None => Ok(ok()),
        Some(error) if outcome.full => Err(Answer::coded(
            StatusCode::CONFLICT,
            without_entry(error),
            "IP_LIST_FULL",
        )),
        Some(error) => Err(server_error(without_entry(error))),
    }
}

pub(crate) fn remove_egress_blocked<F: HostFirewall>(
    firewall: &F,
    call: &Call<'_>,
) -> Result<Answer, Answer> {
    let entry: IpEntry = decode(call.body, "invalid body")?;
    let outcome = change(
        firewall,
        ListChange::RemoveEgressBlocked(vec![entry]),
        bad_request,
    )?;
    match outcome.errors.first() {
        None => Ok(ok()),
        Some(error) => Err(server_error(without_entry(error))),
    }
}

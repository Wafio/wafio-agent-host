//! One change an operator makes on the host, after the lockout check.

use std::time::Duration;

use wafio_host_bpf::MapError;
use wafio_host_geo::CountryCode;
use wafio_host_model::{
    firewall::{
        CountryEntry, DesiredState, GeoMode, GuardFinding, IpEntry, ListChange, ListOutcome,
        PortPolicy, PortPolicyKey, check_local_change, clip, normalize_country, normalize_scopes,
    },
    ip::IpPrefix,
};

use crate::{
    LocalError,
    clock::Now,
    config,
    dataplane::{Dataplane, Host},
    geo_maps, geo_sync, jail,
    keys::port_key,
    list_maps::{self, List, ListError, NewEntry},
    listing, port_rules,
};

#[cfg(test)]
mod tests;

/// The rules and allowlist entries the lockout check reads.
const CHECKED_RULES: usize = 4096;
const CHECKED_ENTRIES: usize = 20_000;

pub(crate) fn change(
    dataplane: &mut Dataplane,
    host: &Host<'_>,
    change: &ListChange,
) -> Result<ListOutcome, LocalError> {
    check_input(change)?;
    let now = Now::read();
    if checks_lockout(change) {
        let state = current(dataplane, now).map_err(LocalError::Map)?;
        let facts = host.facts(dataplane, now.wall);
        let warnings = check_local_change(change, &state, &facts).map_err(LocalError::Refused)?;
        for GuardFinding { code, detail } in &warnings {
            let code = code.as_str();
            tracing::warn!("[ebpf] local API: firewall lockout check: {code}: {detail}");
        }
    }

    let maps = &mut dataplane.maps;
    match change {
        ListChange::SetConfig(config) => {
            // After the lockout check: a request that fails both is answered as a lockout.
            config::check(config).map_err(LocalError::Invalid)?;
            config::write(maps, config).map_err(|(_, error)| LocalError::Write(error))?;
            Ok(done(1))
        }
        ListChange::SetPortPolicyConfig(policy) => {
            port_rules::check_policy(policy, host.egress_hook).map_err(LocalError::Invalid)?;
            port_rules::warn_ignored(policy, host.features);
            port_rules::write_policy(maps, policy).map_err(LocalError::Write)?;
            Ok(done(1))
        }
        ListChange::UpsertPortPolicies(rules) => upsert_rules(dataplane, rules, now),
        ListChange::RemovePortPolicy(key) => remove_rule(dataplane, key),
        ListChange::SetCountries(countries) => set_countries(dataplane, countries),
        ListChange::Jail(entries) => Ok(jail_entries(dataplane, entries, now, false)),
        ListChange::AddBlocked(entries) => Ok(add(dataplane, host, List::Block, entries, now)),
        ListChange::AddAllowed(entries) => Ok(add(dataplane, host, List::Allow, entries, now)),
        ListChange::AddEgressBlocked(entries) => {
            Ok(add(dataplane, host, List::Egress, entries, now))
        }
        ListChange::RemoveBlocked(entries) => Ok(remove(dataplane, List::Block, entries)),
        ListChange::RemoveAllowed(entries) => Ok(remove(dataplane, List::Allow, entries)),
        ListChange::RemoveEgressBlocked(entries) => Ok(remove(dataplane, List::Egress, entries)),
    }
}

fn done(count: usize) -> ListOutcome {
    ListOutcome {
        done: count,
        ..ListOutcome::default()
    }
}

/// Refuses a whole request for input no entry of it can carry.
fn check_input(change: &ListChange) -> Result<(), LocalError> {
    let entries = match change {
        ListChange::AddBlocked(entries)
        | ListChange::Jail(entries)
        | ListChange::AddAllowed(entries)
        | ListChange::AddEgressBlocked(entries) => entries,
        _ => return Ok(()),
    };
    // A TTL past this wraps when it becomes nanoseconds, and the entry would be permanent.
    let longest = i64::MAX / 1_000_000;
    if let Some(entry) = entries
        .iter()
        .find(|entry| entry.ttl_ms < 0 || entry.ttl_ms > longest)
    {
        let ip = clip(&entry.ip);
        return Err(LocalError::Invalid(format!("{ip}: ttl_ms out of range")));
    }
    let blocks = matches!(change, ListChange::AddBlocked(_) | ListChange::Jail(_));
    if blocks && entries.iter().any(|entry| reaches_this_host(&entry.ip)) {
        let message = "loopback and unspecified addresses cannot be blocked";
        return Err(LocalError::LocalAddress(message.to_owned()));
    }
    Ok(())
}

/// Whether an entry covers a loopback or unspecified address. A `/0` is left to the lockout check.
pub fn reaches_this_host(entry: &str) -> bool {
    let Ok(prefixes) = IpPrefix::cover(entry) else {
        return false;
    };
    let loopback: Vec<IpPrefix> = ["127.0.0.0/8", "::1"]
        .iter()
        .filter_map(|text| text.parse().ok())
        .collect();
    prefixes.iter().any(|prefix| {
        prefix.length() > 0
            && (prefix.address().is_unspecified()
                || loopback
                    .iter()
                    .any(|local| local.contains(prefix) || prefix.contains(local)))
    })
}

fn checks_lockout(change: &ListChange) -> bool {
    !matches!(
        change,
        ListChange::Jail(_)
            | ListChange::RemoveBlocked(_)
            | ListChange::RemoveEgressBlocked(_)
            | ListChange::SetCountries(_)
    )
}

/// The state the host runs now, as the lockout check reads it. Objects without the list tries have no lists.
pub(crate) fn current(dataplane: &mut Dataplane, now: Now) -> Result<DesiredState, MapError> {
    let maps = &mut dataplane.maps;
    let unless_missing = |result: Result<Vec<_>, ListError>| match result {
        Err(ListError::MapsMissing) => Ok(Vec::new()),
        other => other,
    };
    Ok(DesiredState {
        config: Some(config::read(maps)?),
        port_policy_config: Some(port_rules::policy(maps)?),
        port_policies: Some(port_rules::rules(maps, now, CHECKED_RULES)?),
        allowlist: Some(match listing::allowlist(maps, now, CHECKED_ENTRIES) {
            Err(ListError::MapsMissing) => Vec::new(),
            other => other?,
        }),
        blocklist: Some(unless_missing(listing::live_blocks(
            maps,
            List::Block,
            now,
        ))?),
        egress_blocklist: Some(unless_missing(listing::live_blocks(
            maps,
            List::Egress,
            now,
        ))?),
        geo_mode: dataplane.geo.mode.as_str().to_owned(),
        geo_allowed: dataplane
            .geo
            .countries
            .iter()
            .map(CountryCode::to_string)
            .collect(),
        geo_allow_acknowledged: true,
        ..DesiredState::default()
    })
}

/// One bad entry does not stop the others.
fn each<T>(
    entries: &[T],
    name: impl Fn(&T) -> &str,
    mut apply: impl FnMut(&T) -> Result<(), EntryError>,
) -> ListOutcome {
    let mut outcome = ListOutcome::default();
    for entry in entries {
        match apply(entry) {
            Ok(()) => outcome.done += 1,
            Err(error) => {
                outcome.full |= error.full;
                let name = clip(name(entry));
                outcome.errors.push(format!("{name}: {}", error.message));
            }
        }
    }
    outcome
}

struct EntryError {
    message: String,
    full: bool,
}

impl<T: ToString> From<T> for EntryError {
    fn from(error: T) -> Self {
        Self {
            message: error.to_string(),
            full: false,
        }
    }
}

fn list_failure(error: &ListError) -> EntryError {
    EntryError {
        message: error.to_string(),
        full: matches!(error, ListError::Full { .. }),
    }
}

fn add(
    dataplane: &mut Dataplane,
    host: &Host<'_>,
    list: List,
    entries: &[IpEntry],
    now: Now,
) -> ListOutcome {
    let maps = &mut dataplane.maps;
    each(
        entries,
        |entry| &entry.ip,
        |entry| {
            let prefixes = IpPrefix::cover(&entry.ip)?;
            let ports = match list {
                List::Allow => normalize_scopes(&entry.ports).map_err(|finding| finding.detail)?,
                _ => Vec::new(),
            };
            if !ports.is_empty() && prefixes.iter().any(|prefix| prefix.length() == 0) {
                return Err("0.0.0.0/0 and ::/0 cannot be scoped to ports".into());
            }
            let ipv6 = prefixes.iter().any(|prefix| prefix.address().is_ipv6());
            if list == List::Egress && ipv6 && !host.features.egress_ipv6 {
                return Err("IPv6 egress filtering unavailable on attached object".into());
            }
            let expires_ns = now.expires_ns(now.after_ms(entry.ttl_ms));
            for prefix in prefixes {
                let new = NewEntry {
                    prefix,
                    added_ns: now.ktime,
                    expires_ns,
                    ports: &ports,
                    hits: None,
                };
                list_maps::put(maps, list, &new).map_err(|error| list_failure(&error))?;
            }
            Ok(())
        },
    )
}

fn remove(dataplane: &mut Dataplane, list: List, entries: &[IpEntry]) -> ListOutcome {
    let maps = &mut dataplane.maps;
    each(
        entries,
        |entry| &entry.ip,
        |entry| {
            let mut failures = Vec::new();
            for prefix in IpPrefix::cover(&entry.ip)? {
                match list_maps::remove(maps, list, prefix) {
                    Ok(true) => {}
                    Ok(false) => failures.push("key does not exist".to_owned()),
                    Err(error) => failures.push(error.to_string()),
                }
            }
            if failures.is_empty() {
                Ok(())
            } else {
                Err(failures.join("; ").into())
            }
        },
    )
}

/// The `Jail` change of the jail token.
pub(crate) fn push_jail(
    dataplane: &mut Dataplane,
    entries: Vec<IpEntry>,
) -> Result<ListOutcome, LocalError> {
    let change = ListChange::Jail(entries);
    check_input(&change)?;
    let ListChange::Jail(entries) = change else {
        return Ok(ListOutcome::default());
    };
    Ok(jail_entries(dataplane, &entries, Now::read(), true))
}

fn jail_entries(
    dataplane: &mut Dataplane,
    entries: &[IpEntry],
    now: Now,
    pushed: bool,
) -> ListOutcome {
    let (maps, state) = (&mut dataplane.maps, &mut dataplane.jail);
    let jail = if pushed { jail::push } else { jail::add };
    each(
        entries,
        |entry| &entry.ip,
        |entry| {
            let Some(ttl) = u64::try_from(entry.ttl_ms).ok().filter(|&ttl| ttl > 0) else {
                return Err("a jail entry needs ttl_ms".into());
            };
            let refused = state.refused;
            jail(maps, state, &entry.ip, Duration::from_millis(ttl), now).map_err(|message| {
                EntryError {
                    message,
                    full: state.refused > refused,
                }
            })
        },
    )
}

/// The blocked countries of block mode; in allow mode the control plane owns the countries.
fn set_countries(
    dataplane: &mut Dataplane,
    countries: &[CountryEntry],
) -> Result<ListOutcome, LocalError> {
    let maps = &mut dataplane.maps;
    if geo_sync::live_mode(maps) == GeoMode::Allow {
        return Err(LocalError::GeoAllowActive);
    }
    Ok(each(
        countries,
        |country| &country.code,
        |country| {
            let code = normalize_country(&country.code)
                .and_then(CountryCode::new)
                .ok_or("invalid country code (must be 2 letters)")?;
            if country.blocked {
                geo_maps::block(maps, code)?;
            } else if !geo_maps::blocked(maps)?.contains(&code) {
                return Err("key does not exist".into());
            } else {
                geo_maps::unblock(maps, code)?;
            }
            Ok(())
        },
    ))
}

/// Every rule or none.
fn upsert_rules(
    dataplane: &mut Dataplane,
    rules: &[PortPolicy],
    now: Now,
) -> Result<ListOutcome, LocalError> {
    let rules = port_rules::last_per_key(rules);
    for rule in &rules {
        rule.check()
            .map_err(|finding| LocalError::Invalid(finding.detail))?;
    }
    port_rules::batch(&mut dataplane.maps, &rules, now).map_err(LocalError::Invalid)?;
    Ok(done(rules.len()))
}

fn remove_rule(dataplane: &mut Dataplane, key: &PortPolicyKey) -> Result<ListOutcome, LocalError> {
    // The check of a rule also refuses a protocol or direction the key would read as another one.
    PortPolicy {
        port: key.port,
        proto: key.proto.clone(),
        direction: key.direction.clone(),
        action: "drop".to_owned(),
        ..PortPolicy::default()
    }
    .check()
    .map_err(|finding| LocalError::Invalid(finding.detail))?;
    let map_key = port_key(key.port, &key.proto, &key.direction);
    let removed = dataplane
        .maps
        .port_policy
        .remove(&map_key)
        .map_err(LocalError::Write)?;
    let mut outcome = done(usize::from(removed));
    if !removed {
        let (port, proto, direction) = (key.port, &key.proto, &key.direction);
        outcome
            .errors
            .push(format!("{port}/{proto}/{direction}: key does not exist"));
    }
    Ok(outcome)
}

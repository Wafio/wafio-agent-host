//! Writes a desired state to the maps, in an order that never leaves the host more open or more closed than either
//! state. Everything that can be refused is refused before the first write.

use std::io;

use wafio_host_bpf::MapError;
use wafio_host_geo::CountryDb;
use wafio_host_model::{
    firewall::{
        ApplyReport, BlocklistEntry, DesiredState, GeoMode, GuardFinding, check_egress_capacity,
        check_lockout,
    },
    ip::IpPrefix,
};

use crate::{
    ApplyError,
    clock::Now,
    config,
    dataplane::{Dataplane, Host},
    geo_apply::{self, Outcome},
    geo_maps::GeoMaps,
    geo_plan::{self, Failure, Plan},
    ip_lists::{self, Desired},
    list_maps::ListError,
    port_rules::{self, PortWrite},
    prepare::prepare,
    ranges, subnets,
};

#[cfg(test)]
mod tests;

/// The rules a snapshot of the control plane may carry, as many as the map takes.
const MAX_PORT_RULES: usize = 4096;

/// What the checks decided to write.
struct Writes {
    lists: Vec<ip_lists::Write>,
    ports: Vec<PortWrite>,
}

/// What a state asks of the country maps. It takes a walk of the database and, for allow mode, a netlink query: slow
/// enough that both happen before the caller takes the dataplane lock.
pub(crate) struct Countries {
    plan: Plan,
    subnets: Result<Vec<IpPrefix>, Failure>,
}

pub(crate) fn countries(
    host: &Host<'_>,
    state: &DesiredState,
    database: Option<&CountryDb>,
) -> Countries {
    let resolver = database.map(|database| move |codes: &[_]| ranges::resolve(database, codes));
    let plan = geo_plan::plan(
        state,
        host.features,
        resolver
            .as_ref()
            .map(|resolve| resolve as geo_plan::Resolve<'_>),
    );
    let allow = plan.apply && plan.degraded.is_none() && plan.mode == GeoMode::Allow;
    let subnets = if allow {
        local_subnets(host.interface)
    } else {
        Ok(Vec::new())
    };
    Countries { plan, subnets }
}

fn local_subnets(interface: &str) -> Result<Vec<IpPrefix>, Failure> {
    let unreadable = |reason: String| {
        let message = format!("the attached interface's subnets could not be read: {reason}");
        Failure::new(geo_apply::SUBNETS_UNREADABLE, message)
    };
    if interface.is_empty() {
        return Err(unreadable("no interface attached".to_owned()));
    }
    subnets::of_interface(interface).map_err(|error| unreadable(format!("{interface}: {error}")))
}

fn refused(finding: GuardFinding) -> ApplyError {
    ApplyError::Refused(vec![finding])
}

fn list_error(part: &'static str, error: ListError) -> ApplyError {
    tracing::warn!("[ebpf-grpc] {error}");
    match error {
        ListError::MapsMissing | ListError::EgressSubnetsMissing => {
            ApplyError::Invalid(error.to_string())
        }
        // The part names the list; the entry that failed goes with the cause.
        ListError::Map {
            prefix,
            source: MapError::Io(cause),
            ..
        } => {
            let cause = io::Error::new(cause.kind(), format!("{prefix}: {cause}"));
            ApplyError::Map {
                part,
                source: MapError::Io(cause),
            }
        }
        error => ApplyError::Map {
            part,
            source: error.into(),
        },
    }
}

fn check_values(state: &DesiredState, egress_ipv6: bool) -> Result<(), ApplyError> {
    if let Some(config) = &state.config {
        config::check(config).map_err(ApplyError::Invalid)?;
    }
    if state
        .port_policies
        .as_ref()
        .is_some_and(|rules| rules.len() > MAX_PORT_RULES)
    {
        let message = "port policy snapshot exceeds map capacity";
        return Err(ApplyError::Invalid(message.to_owned()));
    }
    if let Some(entries) = &state.egress_blocklist {
        check_egress_capacity(entries).map_err(refused)?;
        let is_v6 = |entry: &BlocklistEntry| {
            IpPrefix::cover(&entry.ip)
                .is_ok_and(|prefixes| prefixes.iter().any(|p| p.address().is_ipv6()))
        };
        if !egress_ipv6 && entries.iter().any(is_v6) {
            let message = "IPv6 egress filtering unavailable on attached object";
            return Err(ApplyError::Invalid(message.to_owned()));
        }
    }
    Ok(())
}

/// Reads the maps and decides every write of the lists and the port rules; no map changes.
fn resolve(
    dataplane: &mut Dataplane,
    host: &Host<'_>,
    state: &DesiredState,
    now: Now,
) -> Result<Writes, ApplyError> {
    let desired = Desired {
        allow: state.allowlist.as_deref(),
        block: state.blocklist.as_deref(),
        egress: state.egress_blocklist.as_deref(),
    };
    let maps = &mut dataplane.maps;
    let live =
        ip_lists::live(maps, &desired, now).map_err(|error| list_error("IP lists", error))?;
    let lists =
        ip_lists::plan(&desired, &live, |side| side.capacity(maps), now.wall).map_err(refused)?;

    let mut ports = Vec::new();
    if let Some(rules) = &state.port_policies {
        let failed = |source| ApplyError::Map {
            part: "port rules",
            source,
        };
        let held = port_rules::rules(maps, now, usize::MAX).map_err(failed)?;
        let capacity = maps.port_policy.capacity() as usize;
        ports = port_rules::plan(&held, rules, capacity).map_err(refused)?;
    }
    if let Some(policy) = &state.port_policy_config {
        port_rules::check_policy(policy, host.egress_hook).map_err(ApplyError::Invalid)?;
        port_rules::warn_ignored(policy, host.features);
    }
    Ok(Writes { lists, ports })
}

/// The order: the switches and limits, the address lists (see `ip_lists::plan`), the port rules (see
/// `port_rules::plan`), the port policy that may turn them into a default deny, and the countries last (see
/// `geo_apply`), which never fail the apply.
fn write(
    dataplane: &mut Dataplane,
    state: &DesiredState,
    writes: &Writes,
    countries: &Countries,
    now: Now,
) -> Result<(), ApplyError> {
    let maps = &mut dataplane.maps;
    if let Some(config) = &state.config {
        config::write(maps, config).map_err(|(part, source)| ApplyError::Map { part, source })?;
    }
    ip_lists::execute(maps, &writes.lists, now)
        .map_err(|(side, error)| list_error(side.name(), error))?;
    port_rules::execute(maps, &writes.ports, now).map_err(|source| ApplyError::Map {
        part: "port rules",
        source,
    })?;
    if let Some(policy) = &state.port_policy_config {
        port_rules::write_policy(maps, policy).map_err(|source| ApplyError::Map {
            part: "port policy config",
            source,
        })?;
    }

    let local = || countries.subnets.clone();
    let mut geo = GeoMaps {
        maps,
        record: &mut dataplane.geo,
    };
    match geo_apply::apply(&mut geo, &countries.plan, &local) {
        Outcome::Untouched => {}
        Outcome::Enforced => dataplane.geo_degraded = None,
        Outcome::Degraded(degraded) => dataplane.geo_degraded = Some(degraded),
    }
    Ok(())
}

/// The trace config is not the firewall's. After an error other than a refusal the maps may hold a part of the state,
/// and the caller restores its snapshot.
pub(crate) fn apply(
    dataplane: &mut Dataplane,
    host: &Host<'_>,
    state: &DesiredState,
    countries: Countries,
) -> Result<ApplyReport, ApplyError> {
    let now = Now::read();
    let mut state = state.clone();
    let skipped = prepare(&mut state, host.features.allowlist_ports);
    let facts = host.facts(dataplane, now.wall);
    let warnings = check_lockout(&state, &facts).map_err(ApplyError::Refused)?;
    check_values(&state, host.features.egress_ipv6)?;
    let writes = resolve(dataplane, host, &state, now)?;
    write(dataplane, &state, &writes, &countries, now)?;
    dataplane.scoped_skipped = skipped;
    Ok(ApplyReport {
        warnings,
        scoped_entries_skipped: skipped,
        geo_degraded: dataplane.geo_degraded.clone(),
    })
}

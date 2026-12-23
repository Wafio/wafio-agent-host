//! Turns the country part of a desired state into what to enforce, before any map is written.

use std::{collections::HashSet, fmt};

use wafio_host_geo::CountryCode;
use wafio_host_model::{
    firewall::{
        DesiredState, FeatureSet, GeoMode, GuardCode, GuardFinding, geo_ranges_fit,
        normalize_country,
    },
    ip::IpPrefix,
};

#[cfg(test)]
mod tests;

/// Codes with no counterpart among the refusals of the control plane.
const DATASET_UNREADABLE: &str = "GEO_DATASET_UNREADABLE";
const NO_DATASET: &str = "GEO_DATASET_MISSING";

/// Why a geo policy, or a part of it, is not in force.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Failure {
    pub code: &'static str,
    pub message: String,
}

impl Failure {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl From<GuardFinding> for Failure {
    fn from(finding: GuardFinding) -> Self {
        Self::new(finding.code.as_str(), finding.detail)
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

/// What the host should enforce. A degraded block plan still applies, without its ranges.
#[derive(Debug)]
pub(crate) struct Plan {
    /// `false`: the state says nothing about countries, or the maps must stay as they are.
    pub apply: bool,
    pub mode: GeoMode,
    /// The countries of the reactive map (block mode).
    pub blocked: Vec<CountryCode>,
    /// The countries the ranges cover.
    pub codes: Vec<CountryCode>,
    pub prefixes: Vec<IpPrefix>,
    pub degraded: Option<Failure>,
}

impl Plan {
    fn keep(degraded: Option<Failure>) -> Self {
        Self {
            apply: false,
            mode: GeoMode::Block,
            blocked: Vec::new(),
            codes: Vec::new(),
            prefixes: Vec::new(),
            degraded,
        }
    }
}

/// The address ranges of countries, from the database the host holds.
pub(crate) type Resolve<'a> = &'a dyn Fn(&[CountryCode]) -> Result<Vec<IpPrefix>, String>;

fn country(code: &str) -> Option<CountryCode> {
    normalize_country(code).and_then(CountryCode::new)
}

/// The blocked countries, once each, in the order the state names them.
fn blocked(state: &DesiredState) -> Vec<CountryCode> {
    let mut seen = HashSet::new();
    state
        .geo_blocked
        .iter()
        .flatten()
        .filter(|entry| entry.blocked)
        .filter_map(|entry| country(&entry.code))
        .filter(|&code| seen.insert(code))
        .collect()
}

/// Why this host cannot enforce allow mode, if it cannot.
fn allow_obstacle(features: FeatureSet, dataset: bool) -> Option<Failure> {
    let (code, detail) = if !features.lockout_exemptions {
        (
            GuardCode::DataplaneOutdated,
            "the attached eBPF objects predate the reply and control-plane exemptions; egress Deny All and 0.0.0.0/0 \
             or ::/0 blocklist entries need the current objects",
        )
    } else if !features.geo_allow {
        return Some(crate::geo_sync::unsupported_allow());
    } else if !dataset {
        (
            GuardCode::GeoAllowNoDataset,
            "geo allow mode needs the GeoIP country database on the host agent (security data geoip-country); none is \
             loaded",
        )
    } else {
        return None;
    };
    Some(Failure::new(code.as_str(), detail))
}

pub(crate) fn plan(
    state: &DesiredState,
    features: FeatureSet,
    dataset: Option<Resolve<'_>>,
) -> Plan {
    let enabled = state
        .config
        .as_ref()
        .is_none_or(|config| config.global.enable_geoblock);
    let Some(mode) = GeoMode::parse(&state.geo_mode) else {
        return Plan::keep(Some(Failure::new(
            GuardCode::GeoModeInvalid.as_str(),
            r#"geo mode must be "block" or "allow""#,
        )));
    };
    let mut plan = Plan {
        apply: true,
        ..Plan::keep(None)
    };
    if !enabled {
        return plan;
    }
    if mode == GeoMode::Block && state.geo_blocked.is_none() {
        return Plan::keep(None);
    }
    plan.mode = mode;
    if mode == GeoMode::Allow {
        plan.codes = state
            .geo_allowed
            .iter()
            .filter_map(|code| country(code))
            .collect();
        plan.degraded = allow_obstacle(features, dataset.is_some());
        if plan.degraded.is_some() {
            return plan;
        }
    } else {
        plan.blocked = blocked(state);
        plan.codes.clone_from(&plan.blocked);
    }
    if !plan.codes.is_empty() {
        match ranges(dataset, &plan.codes) {
            Ok(prefixes) => plan.prefixes = prefixes,
            Err(failure) => {
                plan.degraded = Some(failure);
                return plan;
            }
        }
    }
    if mode == GeoMode::Allow && plan.prefixes.is_empty() {
        plan.degraded = Some(Failure::new(
            GuardCode::GeoAllowNoRanges.as_str(),
            "the GeoIP country database has no address range for the allowed countries; allow mode would drop every \
             public source",
        ));
    }
    plan
}

/// Ranges that fit the tries. Without a database the block list is not enforced at all, which the status must say.
fn ranges(dataset: Option<Resolve<'_>>, codes: &[CountryCode]) -> Result<Vec<IpPrefix>, Failure> {
    let resolve = dataset.ok_or_else(|| {
        Failure::new(
            NO_DATASET,
            "the block list needs the GeoIP country database on the host agent (security data geoip-country); none \
             is loaded, so no country is blocked",
        )
    })?;
    let prefixes = resolve(codes).map_err(|error| {
        let message = format!("the GeoIP country database could not be read: {error}");
        Failure::new(DATASET_UNREADABLE, message)
    })?;
    geo_ranges_fit(prefixes.clone())?;
    Ok(prefixes)
}

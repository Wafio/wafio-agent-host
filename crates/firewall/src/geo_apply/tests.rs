//! The order of the geo writes and what a failed one leaves, against the golden cases.

use std::collections::HashMap;

use serde::Deserialize;
use serde_json::json;
use wafio_host_golden::{Case, load};
use wafio_host_model::firewall::{
    CountryEntry, DesiredState, FeatureSet, FullConfig, GlobalConfig,
};

use super::*;
use crate::geo_plan;

/// Records the calls of an apply.
#[derive(Default)]
struct Recorded {
    blocked: Vec<CountryCode>,
    log: Vec<String>,
    fail_ranges: bool,
    fail_restore: bool,
}

impl GeoDataplane for Recorded {
    type Snapshot = ();

    fn capture(&mut self) -> Result<(), Failure> {
        self.log.push("capture".to_owned());
        Ok(())
    }

    fn restore(&mut self, (): ()) -> Result<(), Failure> {
        self.log.push("restore".to_owned());
        if self.fail_restore {
            return Err(Failure::new(APPLY_FAILED, "out of memory"));
        }
        Ok(())
    }

    fn blocked_countries(&mut self) -> Result<Vec<CountryCode>, Failure> {
        Ok(self.blocked.clone())
    }

    fn block_country(&mut self, code: CountryCode) -> Result<(), Failure> {
        self.blocked.push(code);
        self.log.push(format!("block {code}"));
        Ok(())
    }

    fn unblock_country(&mut self, code: CountryCode) -> Result<(), Failure> {
        self.blocked.retain(|&held| held != code);
        self.log.push(format!("unblock {code}"));
        Ok(())
    }

    fn set_local_subnets(&mut self, subnets: &[IpPrefix]) -> Result<(), Failure> {
        self.log.push(format!("subnets {}", subnets.len()));
        Ok(())
    }

    fn apply_ranges(
        &mut self,
        mode: GeoMode,
        codes: &[CountryCode],
        prefixes: &[IpPrefix],
    ) -> Result<(), Failure> {
        if self.fail_ranges {
            return Err(Failure::new(APPLY_FAILED, "map full"));
        }
        let codes: Vec<String> = codes.iter().map(CountryCode::to_string).collect();
        let (mode, codes, count) = (mode.as_str(), codes.join(","), prefixes.len());
        self.log.push(format!("ranges {mode} {codes} {count}"));
        Ok(())
    }
}

fn country(code: &str) -> CountryCode {
    code.parse().unwrap()
}

fn subnet() -> Result<Vec<IpPrefix>, Failure> {
    Ok(IpPrefix::cover("192.168.1.0/24").unwrap())
}

#[derive(Deserialize)]
struct Dataset {
    ranges: Option<HashMap<String, Vec<String>>>,
    #[serde(default)]
    unreadable: bool,
}

impl Dataset {
    fn resolve(&self, codes: &[CountryCode]) -> Result<Vec<IpPrefix>, String> {
        if self.unreadable {
            return Err("bad file".to_owned());
        }
        Ok(codes
            .iter()
            .filter_map(|code| self.ranges.as_ref()?.get(code.as_str()))
            .flatten()
            .flat_map(|text| IpPrefix::cover(text).unwrap())
            .collect())
    }
}

#[derive(Deserialize)]
struct Input {
    geoblock_enabled: Option<bool>,
    geo_mode: String,
    geo_blocked: Option<Vec<CountryEntry>>,
    geo_allowed: Option<Vec<String>>,
    exemptions: bool,
    geo_allow: bool,
    dataset: Option<Dataset>,
    current_blocked: Option<Vec<String>>,
}

#[test]
fn golden_plans() {
    for case in load::<Vec<Case<Input>>>("geo_plan") {
        let input = &case.input;
        let state = DesiredState {
            config: input.geoblock_enabled.map(|enable_geoblock| FullConfig {
                global: GlobalConfig {
                    enable_geoblock,
                    ..GlobalConfig::default()
                },
                ..FullConfig::default()
            }),
            geo_mode: input.geo_mode.clone(),
            geo_blocked: input.geo_blocked.clone(),
            geo_allowed: input.geo_allowed.clone().unwrap_or_default(),
            ..DesiredState::default()
        };
        let features = FeatureSet {
            lockout_exemptions: input.exemptions,
            geo_allow: input.geo_allow,
            ..FeatureSet::default()
        };
        let resolve = |codes: &[CountryCode]| input.dataset.as_ref().unwrap().resolve(codes);
        let dataset = input
            .dataset
            .is_some()
            .then_some(&resolve as geo_plan::Resolve<'_>);
        let plan = geo_plan::plan(&state, features, dataset);

        let mut dataplane = Recorded {
            blocked: input
                .current_blocked
                .iter()
                .flatten()
                .map(|c| country(c))
                .collect(),
            ..Recorded::default()
        };
        let outcome = apply(&mut dataplane, &plan, &subnet);
        let (code, state, reason) = match &outcome {
            Outcome::Degraded(degraded) => {
                (degraded.code, degraded.state, degraded.message.as_str())
            }
            Outcome::Untouched | Outcome::Enforced => ("", "", ""),
        };
        let text =
            |codes: &[CountryCode]| codes.iter().map(CountryCode::to_string).collect::<Vec<_>>();
        dataplane.log.retain(|call| call != "capture");
        case.check(&json!({
            "apply": plan.apply,
            "mode": if plan.apply { plan.mode.as_str() } else { "" },
            "blocked": text(&plan.blocked),
            "codes": text(&plan.codes),
            "prefixes": plan
                .prefixes
                .iter()
                .map(|p| format!("{}/{}", p.address(), p.length()))
                .collect::<Vec<_>>(),
            "degraded_code": plan.degraded.as_ref().map_or("", |failure| failure.code),
            "writes": dataplane.log,
            "status_code": code,
            "status_state": state,
            "status_reason": reason,
        }));
    }
}

fn block_plan(blocked: &str) -> Plan {
    Plan {
        apply: true,
        mode: GeoMode::Block,
        blocked: vec![country(blocked)],
        codes: vec![country(blocked)],
        prefixes: IpPrefix::cover("1.80.0.0/13").unwrap(),
        degraded: None,
    }
}

fn blocking_china() -> Recorded {
    Recorded {
        blocked: vec![country("CN")],
        ..Recorded::default()
    }
}

#[test]
fn a_failed_write_puts_the_ranges_and_the_countries_back() {
    let mut dataplane = Recorded {
        fail_ranges: true,
        ..blocking_china()
    };
    let outcome = apply(&mut dataplane, &block_plan("RU"), &subnet);
    assert_eq!(outcome, degraded(APPLY_FAILED, KEPT, "map full".to_owned()));
    assert!(dataplane.log.contains(&"restore".to_owned()));
    assert_eq!(dataplane.blocked, [country("CN")]);
}

#[test]
fn a_failed_rollback_is_reported_as_mixed() {
    let mut dataplane = Recorded {
        fail_ranges: true,
        fail_restore: true,
        ..blocking_china()
    };
    let outcome = apply(&mut dataplane, &block_plan("RU"), &subnet);
    let message = "map full; geo rollback failed: out of memory".to_owned();
    assert_eq!(outcome, degraded(APPLY_FAILED, MIXED, message));
}

#[test]
fn an_unreadable_interface_fails_the_switch_to_allow() {
    let allow = Plan {
        mode: GeoMode::Allow,
        blocked: Vec::new(),
        ..block_plan("ID")
    };
    let unreadable = || Err(Failure::new(SUBNETS_UNREADABLE, "eth0: permission denied"));
    let mut dataplane = blocking_china();
    let outcome = apply(&mut dataplane, &allow, &unreadable);
    let message = "eth0: permission denied".to_owned();
    assert_eq!(outcome, degraded(SUBNETS_UNREADABLE, KEPT, message));
    assert_eq!(dataplane.log, ["capture", "restore"]);
    assert_eq!(dataplane.blocked, [country("CN")]);
}

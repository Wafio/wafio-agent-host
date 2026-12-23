//! Ranges past the tries. The other cases are golden ones, replayed with the writes they lead to.

use std::net::IpAddr;

use wafio_host_model::firewall::CountryEntry;

use super::*;

/// One range more than a family holds, every other address so that nothing merges.
fn too_many(_: &[CountryCode]) -> Result<Vec<IpPrefix>, String> {
    Ok((0..=262_144u32)
        .filter_map(|at| IpPrefix::new(IpAddr::from((0x0a00_0000 + at * 2).to_be_bytes()), 32))
        .collect())
}

#[test]
fn ranges_past_the_capacity_degrade_the_plan_instead_of_being_cut() {
    let features = FeatureSet {
        lockout_exemptions: true,
        geo_allow: true,
        ..FeatureSet::default()
    };
    for mode in ["block", "allow"] {
        let state = DesiredState {
            geo_mode: mode.to_owned(),
            geo_blocked: Some(vec![CountryEntry {
                code: "ID".to_owned(),
                blocked: true,
            }]),
            geo_allowed: vec!["ID".to_owned()],
            ..DesiredState::default()
        };
        let plan = plan(&state, features, Some(&too_many));
        assert!(plan.apply && plan.prefixes.is_empty(), "{mode}");
        assert_eq!(
            plan.degraded.unwrap().code,
            "GEO_RANGES_EXCEED_CAPACITY",
            "{mode}"
        );
    }
}

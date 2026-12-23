//! Writes a geo plan. A failed write puts the previous country rules back and never fails the rest of the apply.

use std::collections::BTreeSet;

use wafio_host_geo::CountryCode;
use wafio_host_model::{
    firewall::{GeoDegraded, GeoMode},
    ip::IpPrefix,
};

use crate::geo_plan::{Failure, Plan};

#[cfg(test)]
mod tests;

/// The previous rules are enforced.
pub(crate) const KEPT: &str = "kept";
/// Block mode with the blocked-country map only.
pub(crate) const RANGES_CLEARED: &str = "ranges_cleared";
/// The rollback of a failed write failed as well.
pub(crate) const MIXED: &str = "mixed";

/// A failed map write that has no code of its own.
pub(crate) const APPLY_FAILED: &str = "GEO_APPLY_FAILED";
pub(crate) const SUBNETS_UNREADABLE: &str = "GEO_LOCAL_SUBNETS_UNREADABLE";

/// The country maps of a host.
pub(crate) trait GeoDataplane {
    type Snapshot;

    fn capture(&mut self) -> Result<Self::Snapshot, Failure>;
    fn restore(&mut self, snapshot: Self::Snapshot) -> Result<(), Failure>;
    fn blocked_countries(&mut self) -> Result<Vec<CountryCode>, Failure>;
    fn block_country(&mut self, code: CountryCode) -> Result<(), Failure>;
    fn unblock_country(&mut self, code: CountryCode) -> Result<(), Failure>;
    fn set_local_subnets(&mut self, subnets: &[IpPrefix]) -> Result<(), Failure>;
    fn apply_ranges(
        &mut self,
        mode: GeoMode,
        codes: &[CountryCode],
        prefixes: &[IpPrefix],
    ) -> Result<(), Failure>;
}

/// The subnets of the interface XDP is attached to, read when allow mode needs them.
pub(crate) type Subnets<'a> = &'a dyn Fn() -> Result<Vec<IpPrefix>, Failure>;

/// What an apply did to the country rules.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// The state said nothing about them.
    Untouched,
    Enforced,
    Degraded(GeoDegraded),
}

fn degraded(code: &'static str, state: &'static str, message: String) -> Outcome {
    Outcome::Degraded(GeoDegraded {
        code,
        state,
        message,
    })
}

/// Writes the country part of a plan in the order of `write`. A failed write restores the ranges, the mode and the
/// blocked countries, so the previous policy stays in force.
pub(crate) fn apply<D: GeoDataplane>(
    dataplane: &mut D,
    plan: &Plan,
    subnets: Subnets<'_>,
) -> Outcome {
    let Some(failure) = &plan.degraded else {
        if !plan.apply {
            return Outcome::Untouched;
        }
        let codes = (&plan.codes[..], &plan.prefixes[..]);
        return match commit(dataplane, plan, codes, subnets) {
            Ok(()) => Outcome::Enforced,
            Err((error, state)) => {
                let code = error.code;
                tracing::warn!("[ebpf-grpc] geo policy not applied ({code}): {error}");
                degraded(code, state, error.message)
            }
        };
    };
    let code = failure.code;
    if !plan.apply || plan.mode != GeoMode::Block {
        tracing::warn!(
            "[ebpf-grpc] geo policy not applied ({code}): {failure}; the previous geo state stays, every other rule is \
             applied"
        );
        return degraded(code, KEPT, failure.message.clone());
    }
    // A mode the operator switched away from never stays live, so block mode is entered without the ranges.
    tracing::warn!(
        "[ebpf-grpc] geo block list not loaded ({code}): {failure}; block mode with the reactive country map only"
    );
    match commit(dataplane, plan, (&[], &[]), subnets) {
        Ok(()) => degraded(code, RANGES_CLEARED, failure.message.clone()),
        Err((error, state)) => degraded(code, state, format!("{failure}; {error}")),
    }
}

/// Writes, and on a failure restores what was there. The error says which of the two is now in force.
fn commit<D: GeoDataplane>(
    dataplane: &mut D,
    plan: &Plan,
    (codes, prefixes): (&[CountryCode], &[IpPrefix]),
    subnets: Subnets<'_>,
) -> Result<(), (Failure, &'static str)> {
    let kept = |error| (error, KEPT);
    let snapshot = dataplane.capture().map_err(kept)?;
    let previous = dataplane.blocked_countries().map_err(kept)?;
    let Err(error) = write(dataplane, plan, codes, prefixes, subnets) else {
        return Ok(());
    };
    let restored = dataplane.restore(snapshot);
    let countries = set_countries(dataplane, &previous);
    match restored.and(countries) {
        Ok(()) => Err((error, KEPT)),
        Err(rollback) => {
            let message = format!("{error}; geo rollback failed: {rollback}");
            Err((Failure::new(error.code, message), MIXED))
        }
    }
}

/// The order that keeps a blocked source blocked until the new mode is live:
///
/// - allow: the interface subnets (private UDP sources), the allowed ranges and the mode switch, then the reactive
///   map, which only block mode reads, empties;
/// - block (and geo off): the reactive map, then the ranges, which switch the mode first.
fn write<D: GeoDataplane>(
    dataplane: &mut D,
    plan: &Plan,
    codes: &[CountryCode],
    prefixes: &[IpPrefix],
    subnets: Subnets<'_>,
) -> Result<(), Failure> {
    if plan.mode == GeoMode::Allow {
        // An unreadable interface fails the switch: an empty table would drop the UDP of the local network.
        let local = subnets()?;
        dataplane.set_local_subnets(&local)?;
        dataplane.apply_ranges(plan.mode, codes, prefixes)?;
        return set_countries(dataplane, &[]);
    }
    set_countries(dataplane, &plan.blocked)?;
    dataplane.apply_ranges(GeoMode::Block, codes, prefixes)
}

/// Makes the reactive blocked-country map hold exactly `codes`.
fn set_countries<D: GeoDataplane>(dataplane: &mut D, codes: &[CountryCode]) -> Result<(), Failure> {
    let held: BTreeSet<CountryCode> = dataplane.blocked_countries()?.into_iter().collect();
    let wanted: BTreeSet<CountryCode> = codes.iter().copied().collect();
    for &code in held.difference(&wanted) {
        dataplane.unblock_country(code)?;
    }
    for &code in codes {
        if !held.contains(&code) {
            dataplane.block_country(code)?;
        }
    }
    Ok(())
}

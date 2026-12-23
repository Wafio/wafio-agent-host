//! The country maps: what a replacement reads, writes and restores.

use wafio_host_bpf::{FirewallMaps, MapError, abi::GeoCountryVal};
use wafio_host_geo::CountryCode;
use wafio_host_model::{firewall::GeoMode, ip::IpPrefix};

use crate::{
    clock::Now,
    geo_apply::{APPLY_FAILED, GeoDataplane},
    geo_plan::Failure,
    geo_sync::{self, Ranges},
    keys::{country_key, country_of_key},
};

/// What the host enforces, as of the last complete apply.
#[derive(Clone, Debug, Default)]
pub(crate) struct GeoRecord {
    pub mode: GeoMode,
    pub countries: Vec<CountryCode>,
    pub ranges_v4: usize,
    pub ranges_v6: usize,
}

pub(crate) struct GeoSnapshot {
    ranges: Ranges,
    record: Option<wafio_host_bpf::abi::GeoConfig>,
    state: GeoRecord,
}

pub(crate) struct GeoMaps<'a> {
    pub maps: &'a mut FirewallMaps,
    pub record: &'a mut GeoRecord,
}

pub(crate) fn capture(
    maps: &mut FirewallMaps,
    record: &GeoRecord,
) -> Result<GeoSnapshot, MapError> {
    Ok(GeoSnapshot {
        ranges: geo_sync::read_ranges(maps)?,
        record: geo_sync::read_record(maps)?,
        state: record.clone(),
    })
}

/// Puts the ranges and the mode back by difference, in the order of `geo_sync::plan_sync`. When that fails too, the
/// record is read from what the maps now hold.
pub(crate) fn restore(
    maps: &mut FirewallMaps,
    record: &mut GeoRecord,
    snapshot: GeoSnapshot,
) -> Result<(), String> {
    let restored = write_back(maps, &snapshot);
    match restored {
        Ok(()) => {
            *record = snapshot.state;
            Ok(())
        }
        Err(error) => {
            *record = GeoRecord {
                mode: geo_sync::live_mode(maps),
                ..GeoRecord::default()
            };
            let ranges = geo_sync::read_ranges(maps).unwrap_or_default();
            let v4 = ranges
                .keys()
                .filter(|range| range.address().is_ipv4())
                .count();
            (record.ranges_v4, record.ranges_v6) = (v4, ranges.len() - v4);
            Err(format!("rollback geo: {error}"))
        }
    }
}

fn write_back(maps: &mut FirewallMaps, snapshot: &GeoSnapshot) -> Result<(), MapError> {
    let existing = geo_sync::read_ranges(maps)?;
    let writes = geo_sync::plan_sync(
        &existing,
        &snapshot.ranges,
        snapshot.record.unwrap_or_default(),
        snapshot.record.is_some(),
        geo_sync::capacity(maps),
    );
    geo_sync::execute(maps, &writes).map_err(|(_, error)| error)
}

/// Sorted.
pub(crate) fn blocked(maps: &FirewallMaps) -> Result<Vec<CountryCode>, MapError> {
    let mut codes = Vec::new();
    maps.geo_blocked.for_each(&mut |&key, value| {
        if value.blocked == 1 {
            codes.extend(country_of_key(key));
        }
    })?;
    codes.sort_unstable();
    Ok(codes)
}

pub(crate) fn block(maps: &mut FirewallMaps, code: CountryCode) -> Result<(), MapError> {
    let value = GeoCountryVal {
        blocked: 1,
        ..GeoCountryVal::default()
    };
    maps.geo_blocked.insert(&country_key(code), &value)
}

/// A country that is not listed is already unblocked.
pub(crate) fn unblock(maps: &mut FirewallMaps, code: CountryCode) -> Result<(), MapError> {
    maps.geo_blocked.remove(&country_key(code)).map(drop)
}

fn failed(what: &str, error: MapError) -> Failure {
    Failure::new(APPLY_FAILED, format!("{what}: {error}"))
}

impl GeoDataplane for GeoMaps<'_> {
    type Snapshot = GeoSnapshot;

    fn capture(&mut self) -> Result<GeoSnapshot, Failure> {
        capture(self.maps, self.record).map_err(|error| failed("read the geo maps", error))
    }

    fn restore(&mut self, snapshot: GeoSnapshot) -> Result<(), Failure> {
        restore(self.maps, self.record, snapshot)
            .map_err(|message| Failure::new(APPLY_FAILED, message))
    }

    fn blocked_countries(&mut self) -> Result<Vec<CountryCode>, Failure> {
        blocked(self.maps).map_err(|error| failed("read the blocked countries", error))
    }

    fn block_country(&mut self, code: CountryCode) -> Result<(), Failure> {
        block(self.maps, code).map_err(|error| failed(&format!("block country {code}"), error))
    }

    fn unblock_country(&mut self, code: CountryCode) -> Result<(), Failure> {
        unblock(self.maps, code).map_err(|error| failed(&format!("unblock country {code}"), error))
    }

    fn set_local_subnets(&mut self, subnets: &[IpPrefix]) -> Result<(), Failure> {
        geo_sync::set_local_subnets(self.maps, subnets)
            .map_err(|message| Failure::new(APPLY_FAILED, message))
    }

    fn apply_ranges(
        &mut self,
        mode: GeoMode,
        codes: &[CountryCode],
        prefixes: &[IpPrefix],
    ) -> Result<(), Failure> {
        let read = |error| failed("read the geo maps", error);
        let existing = geo_sync::read_ranges(self.maps).map_err(read)?;
        let current = geo_sync::read_record(self.maps).map_err(read)?;
        let replacement = geo_sync::plan_ranges(
            &existing,
            current,
            mode,
            prefixes.to_vec(),
            Now::read().ktime,
            geo_sync::capacity(self.maps),
        )?;
        geo_sync::execute(self.maps, &replacement.writes).map_err(|(range, error)| {
            let what = range.map_or_else(
                || "geo mode".to_owned(),
                |range| format!("geo range {range}"),
            );
            failed(&what, error)
        })?;
        *self.record = GeoRecord {
            mode,
            countries: codes.to_vec(),
            ranges_v4: replacement.v4,
            ranges_v6: replacement.v6,
        };
        Ok(())
    }
}

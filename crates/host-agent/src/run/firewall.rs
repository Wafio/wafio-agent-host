//! The kernel firewall: load, attach, start and stop.

use std::path::{Path, PathBuf};

use wafio_host_bpf::FirewallProgram;
use wafio_host_firewall::{Background, Firewall, Settings};
use wafio_host_geo::CountryDb;

use super::part::{Started, Work};

pub(super) struct FirewallPlan {
    pub xdp_object: PathBuf,
    pub tc_object: PathBuf,
    pub settings: Settings,
    pub country_database: Option<PathBuf>,
}

struct FirewallWork {
    firewall: Firewall,
    background: Background,
}

impl Work for FirewallWork {
    fn stop(self: Box<Self>) -> anyhow::Result<()> {
        Ok(self.firewall.stop(self.background)?)
    }
}

pub(super) fn start(plan: FirewallPlan) -> anyhow::Result<Started<Firewall>> {
    let settings = plan.settings;
    let interface = settings.interface.clone();
    let program = FirewallProgram::load(
        &plan.xdp_object,
        &plan.tc_object,
        &settings.sizes,
        &settings.pin_dir,
    )?;
    let (countries, geo_line) = open_countries(plan.country_database.as_deref());
    let (firewall, background) = Firewall::start(program, settings, countries)?;
    tracing::info!("eBPF kernel firewall active on {interface}");
    tracing::info!("{geo_line}");
    Ok(Started {
        part: firewall.clone(),
        work: Box::new(FirewallWork {
            firewall,
            background,
        }),
    })
}

/// The country database, and what the log says about it. Without one the firewall runs and takes no country rules.
fn open_countries(path: Option<&Path>) -> (Option<CountryDb>, String) {
    let Some(path) = path else {
        let line = "eBPF GeoIP enricher disabled: no MaxMind DB configured (set WAFIO_GEO_COUNTRY_DB_PATH or --geoip-db)";
        return (None, line.to_owned());
    };
    let shown = path.display();
    match CountryDb::open(path) {
        Ok(countries) => {
            let line = format!("eBPF GeoIP enricher active (MaxMind db: {shown})");
            (Some(countries), line)
        }
        Err(error) => {
            let line = format!("eBPF GeoIP enricher disabled: cannot open {shown}: {error}");
            (None, line)
        }
    }
}

#[cfg(test)]
mod tests;

//! Builds the status from what was attached and what the maps hold.

use std::fs;

use wafio_host_bpf::{MapSizes, TcHooks, UnfilteredFamily, XdpMode};
use wafio_host_model::{
    Timestamp,
    firewall::{BASELINE_COVERAGE_NOTES, FeatureSet},
};

use crate::{
    FirewallStatus, Settings, clock::Now, config, dataplane::Dataplane, events::Counters, geo_sync,
    jail, listing, map_usage::Usage,
};

#[cfg(test)]
mod tests;

/// The jailed addresses a status carries; it goes to the control plane every few seconds.
const JAIL_ROWS: usize = 100;

/// The programs on the interface.
#[derive(Debug)]
pub(crate) struct Attached {
    pub interface_index: u32,
    pub started_at: Timestamp,
    /// The mode XDP is in.
    pub xdp_mode: XdpMode,
    /// XDP was detached from the running firewall and is not back.
    pub xdp_lost: bool,
    /// The address families XDP passes without a look.
    pub unfiltered: Vec<UnfilteredFamily>,
}

/// The parts of the status that are not in the maps.
pub(crate) struct Surroundings<'a> {
    pub settings: &'a Settings,
    pub sizes: &'a MapSizes,
    /// `None` when nothing was ever attached.
    pub attached: Option<&'a Attached>,
    pub running: bool,
    /// The TC hooks as last read.
    pub hooks: TcHooks,
    /// What the loaded objects can do.
    pub features: FeatureSet,
    pub counters: Counters,
    pub queue_depth: usize,
    /// Why no event arrives any more.
    pub events_ended: Option<String>,
}

pub(crate) fn report(
    dataplane: &mut Dataplane,
    around: &Surroundings<'_>,
    usage: &Usage,
    now: Now,
) -> FirewallStatus {
    let lists_missing = dataplane.maps.allow4.is_none() || dataplane.maps.block4.is_none();
    let mut status = without_maps(around);
    status.allowlist_scoped_skipped = dataplane.scoped_skipped;
    status.coverage_warnings = warnings(around, &status, lists_missing);
    if around.running {
        live_sections(&mut status, dataplane, around, usage, now);
    }
    status
}

/// The status while the firewall is down.
pub(crate) fn stopped(around: &Surroundings<'_>) -> FirewallStatus {
    let mut status = without_maps(around);
    status.coverage_warnings = warnings(around, &status, true);
    status
}

/// Says that the firewall is down, or a part of it is missing, and when it is tried again. With nothing attached the
/// notes on what the attached objects cannot do would only hide this one.
pub(crate) fn add_down(
    status: &mut FirewallStatus,
    reason: &str,
    next_try: Timestamp,
    interface: &str,
    up: bool,
) {
    reason.clone_into(&mut status.down_reason);
    status.next_retry_at = next_try;
    let whole_seconds =
        Timestamp::from_unix_nanos(next_try.unix_nanos().div_euclid(1_000_000_000) * 1_000_000_000);
    let what = if up && status.running {
        "kernel firewall is incomplete"
    } else {
        "kernel firewall is not running"
    };
    let note = format!("{what}: {reason}; next try at {whole_seconds}");
    if up {
        status.coverage_warnings.push(note);
    } else {
        interface.clone_into(&mut status.interface);
        status.coverage_warnings = vec![note];
    }
}

fn without_maps(around: &Surroundings<'_>) -> FirewallStatus {
    let Surroundings {
        settings,
        running,
        features,
        hooks,
        ..
    } = *around;
    let egress = running && hooks.egress;
    let xdp_lost = running && around.attached.is_some_and(|attached| attached.xdp_lost);
    let mode = match around.attached {
        Some(attached) if running => attached.xdp_mode,
        _ => settings.xdp_mode,
    };
    let mut status = FirewallStatus {
        perf_lost_samples: around.counters.lost,
        decode_failures: around.counters.decode_failures,
        queue_dropped: around.counters.dropped,
        queue_depth: around.queue_depth,
        egress_ipv6_supported: egress && features.egress_ipv6,
        running: running && !xdp_lost,
        xdp_attached: running && !xdp_lost,
        tc_ingress_attached: running && hooks.ingress,
        tc_egress_attached: egress,
        xdp_mode: xdp_mode_name(mode),
        pin_path: settings.pin_dir.display().to_string(),
        kernel_version: kernel_version().unwrap_or_default(),
        lockout_exemptions: egress && features.lockout_exemptions,
        geo_allow_supported: features.geo_allow,
        allowlist_ports_supported: features.allowlist_ports,
        ..FirewallStatus::default()
    };
    if let Some(attached) = around.attached {
        status.interface.clone_from(&settings.interface);
        status.interface_idx = attached.interface_index;
    }
    status
}

fn warnings(
    around: &Surroundings<'_>,
    status: &FirewallStatus,
    lists_missing: bool,
) -> Vec<String> {
    let unfiltered = around
        .attached
        .map_or(&[][..], |attached| &attached.unfiltered);
    let mut warnings = coverage_warnings(status, lists_missing, unfiltered);
    warnings.extend(around.events_ended.clone());
    warnings
}

/// The parts read from the maps of attached programs.
fn live_sections(
    status: &mut FirewallStatus,
    dataplane: &Dataplane,
    around: &Surroundings<'_>,
    usage: &Usage,
    now: Now,
) {
    let maps = &dataplane.maps;
    status.geo_mode = geo_sync::live_mode(maps).as_str();
    status.geo_ranges_v4 = dataplane.geo.ranges_v4;
    status.geo_ranges_v6 = dataplane.geo.ranges_v6;
    if let Some(degraded) = &dataplane.geo_degraded {
        status.geo_degraded_code = degraded.code;
        status.geo_degraded_state = degraded.state;
        status.geo_degraded_message.clone_from(&degraded.message);
    }
    status.map_sizing = usage.sizing(maps, around.sizes);
    let full = status
        .map_sizing
        .as_ref()
        .and_then(|sizing| sizing.full_warning(now.wall));
    status.coverage_warnings.extend(full);
    if let Some(attached) = around.attached {
        status.started_at = attached.started_at;
        status.uptime_seconds = now.wall.saturating_since(attached.started_at).as_secs_f64();
    }
    // The port scan limits are not part of the status.
    status.config = config::read(maps).ok().map(|mut config| {
        config.port_scan = Default::default();
        config
    });
    status.port_policies = listing::port_policies(maps, now)
        .ok()
        .map(listing::without_stamps);
    if let Ok((entries, total)) = jail::listing(maps, now, JAIL_ROWS) {
        status.jail = entries;
        status.jail_count = total;
    }
}

/// What the objects and hooks cannot do, from the baseline notes down to the families XDP does not filter.
fn coverage_warnings(
    status: &FirewallStatus,
    lists_missing: bool,
    unfiltered: &[UnfilteredFamily],
) -> Vec<String> {
    let mut warnings: Vec<String> = BASELINE_COVERAGE_NOTES.map(str::to_owned).to_vec();
    let mut add = |applies: bool, warning: &str| {
        if applies {
            warnings.push(warning.to_owned());
        }
    };
    add(
        !status.egress_ipv6_supported,
        "IPv6 egress filtering unavailable on attached object",
    );
    add(
        !status.lockout_exemptions,
        "attached objects lack the reply and control-plane exemptions; egress Deny All and wildcard blocklists are \
         refused",
    );
    add(
        lists_missing,
        "attached XDP object predates prefix IP lists; allowlist and blocklist changes are refused until the eBPF \
         objects are updated",
    );
    let skipped = status.allowlist_scoped_skipped;
    add(
        skipped > 0,
        &format!(
            "{skipped} port-scoped allowlist entries are not enforced: the attached XDP object predates allowlist \
             port scopes; update the eBPF objects with the agent"
        ),
    );
    add(!status.tc_ingress_attached, "TC ingress is not attached");
    add(!status.tc_egress_attached, "TC egress is not attached");
    warnings.extend(unfiltered.iter().map(ToString::to_string));
    warnings
}

pub(crate) fn xdp_mode_name(mode: wafio_host_bpf::XdpMode) -> &'static str {
    match mode {
        wafio_host_bpf::XdpMode::Auto => "auto",
        wafio_host_bpf::XdpMode::Generic => "skb",
        wafio_host_bpf::XdpMode::Driver => "driver",
        wafio_host_bpf::XdpMode::Offload => "hw",
    }
}

fn kernel_version() -> Option<String> {
    // "Linux version X.Y.Z ..."
    let text = fs::read_to_string("/proc/version").ok()?;
    text.split_whitespace().nth(2).map(str::to_owned)
}

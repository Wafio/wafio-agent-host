//! Brings the firewall up and takes it down under the handle, which exists in both states.

use std::{
    path::Path,
    sync::{Arc, atomic::Ordering},
};

use wafio_host_bpf::{FirewallMaps, FirewallProgram, ObjectFeatures, TcHooks};
use wafio_host_model::{
    Timestamp,
    firewall::{FeatureSet, FullConfig, PortPolicyConfig},
};

use crate::{
    Firewall, StartError, StopError,
    background::Background,
    clock::Now,
    config,
    dataplane::Dataplane,
    handle::lock,
    map_usage::Usage,
    metrics::Readings,
    port_rules,
    ranges::Looked,
    status_report::{Attached, xdp_mode_name},
};

const PROC: &str = "/proc";
const PASSWD: &str = "/etc/passwd";

/// Why the firewall, or a part of it, is not in place, and when it is tried again.
pub(crate) struct Down {
    pub reason: String,
    pub next_try: Timestamp,
}

/// What an attached program brought. A new one starts with all of it fresh, the country cache too.
pub(crate) struct Up {
    pub dataplane: Dataplane,
    pub features: FeatureSet,
    /// `None` for maps without a kernel, as in tests.
    pub attached: Option<Attached>,
    pub usage: Usage,
    pub looked: Looked,
    /// The connection table holds what was there at a start, so geo allow mode may spare it.
    pub taken_over: bool,
}

impl Up {
    fn new(maps: FirewallMaps, features: FeatureSet, attached: Option<Attached>) -> Self {
        Self {
            dataplane: Dataplane::new(maps),
            features,
            attached,
            usage: Usage::default(),
            looked: Looked::default(),
            taken_over: false,
        }
    }
}

fn features_of(object: ObjectFeatures) -> FeatureSet {
    FeatureSet {
        lockout_exemptions: object.lockout_exemptions,
        geo_allow: object.geo_allow,
        allowlist_ports: object.allowlist_ports,
        egress_ipv6: object.egress_ipv6,
        other_protocols: object.other_protocols,
        control_plane_egress: object.control_plane_egress,
    }
}

/// What a set of maps can do, for the tests that have no object.
#[cfg(any(test, feature = "fake"))]
fn features_of_maps(maps: &FirewallMaps) -> FeatureSet {
    FeatureSet {
        lockout_exemptions: maps.cp_endpoints.is_some(),
        geo_allow: maps.geo_config.is_some(),
        allowlist_ports: maps.allow4.is_some() && maps.allow6.is_some(),
        egress_ipv6: maps.egress_subnet6.is_some(),
        other_protocols: true,
        control_plane_egress: maps.agent_uids.is_some(),
    }
}

/// The switches and limits of a host without a policy. A failed write leaves the zero value, which passes everything.
fn write_startup(maps: &mut FirewallMaps) {
    if let Err((part, error)) = config::write(maps, &FullConfig::startup()) {
        tracing::warn!("WARN: write the startup {part}: {error}");
    }
    let off = PortPolicyConfig {
        enabled: false,
        default_ingress: "allow".to_owned(),
        default_egress: "allow".to_owned(),
        ..PortPolicyConfig::default()
    };
    if let Err(error) = port_rules::write_policy(maps, &off) {
        tracing::warn!("WARN: write the startup port policy config: {error}");
    }
}

impl Firewall {
    /// A firewall over maps that no kernel reads, which counts as up and not attached.
    #[cfg(any(test, feature = "fake"))]
    pub fn from_maps(
        maps: FirewallMaps,
        settings: crate::Settings,
        geo: Option<wafio_host_geo::CountryDb>,
    ) -> Self {
        let features = features_of_maps(&maps);
        let firewall = Self::new(settings, geo);
        firewall.install(Up::new(maps, features, None));
        firewall
    }

    fn install(&self, up: Up) {
        *lock(&self.inner.up) = Some(up);
        self.inner.running.store(true, Ordering::Release);
    }

    /// Attaches the program, writes [`FullConfig::startup`] and starts the reader and the jobs, which need a tokio
    /// runtime. Nothing stays attached after an error. Call from `spawn_blocking`, never from an async task.
    pub fn bring_up(&self, mut program: FirewallProgram) -> Result<(), StartError> {
        let mut background = lock(&self.inner.background);
        if self.is_running() {
            return Err(StartError::Running);
        }
        let mut maps = program.take_maps()?;
        // Before the attach: a pinned policy may be for the agents only.
        self.write_agent_users(&mut maps, Path::new(PROC), Path::new(PASSWD));
        let settings = &self.inner.settings;
        let report = program.attach(&settings.interface, settings.xdp_mode)?;
        write_startup(&mut maps);
        // Dropping the program leaves legacy TC filters on the interface, so a start that fails now detaches.
        let started = match self.start_reader(&mut program) {
            Ok(started) => started,
            Err(error) => {
                if let Err(detach) = program.detach() {
                    tracing::warn!("detach after a failed start: {detach}");
                }
                return Err(error);
            }
        };
        let features = features_of(program.object_features());
        let attached = Attached {
            interface_index: report.interface_index,
            started_at: Now::read().wall,
            xdp_mode: report.xdp_mode,
            xdp_lost: false,
            unfiltered: report.xdp_unfiltered,
        };
        *lock(&self.inner.program) = Some(program);
        // An attach puts both on their hooks or fails.
        *lock(&self.inner.hooks) = TcHooks {
            ingress: true,
            egress: true,
        };
        self.install(Up::new(maps, features, Some(attached)));
        *lock(&self.inner.down) = None;
        self.start_jobs(&started);
        *background = Some(started);
        tracing::info!(
            "eBPF started: iface={} (idx {}) xdp={} pin={}",
            settings.interface,
            report.interface_index,
            xdp_mode_name(report.xdp_mode),
            settings.pin_dir.display()
        );
        Ok(())
    }

    fn start_reader(&self, program: &mut FirewallProgram) -> Result<Background, StartError> {
        let mut background = Background::new()?;
        self.inner.events.reopen();
        match program.take_events() {
            Ok(events) => background.read_events(events, Arc::clone(&self.inner.events))?,
            Err(error) => {
                tracing::warn!("WARN: no firewall events: {error}");
                self.inner.events.end(error);
            }
        }
        Ok(background)
    }

    /// Stops the jobs and detaches the programs. Until the next [`bring_up`](Self::bring_up) every call that needs the
    /// maps fails. Call from `spawn_blocking`, never from an async task: it waits for the jobs with
    /// `Handle::current().block_on(..)`.
    pub fn take_down(&self) -> Result<(), StopError> {
        let mut background = lock(&self.inner.background);
        if !self.is_running() {
            return Ok(());
        }
        tracing::info!("stopping eBPF on {} …", self.inner.settings.interface);
        let joined = background.take().map_or(Ok(()), Background::stop);
        self.inner.running.store(false, Ordering::Release);
        *lock(&self.inner.up) = None;
        *lock(&self.inner.readings) = Readings::default();
        let program = lock(&self.inner.program).take();
        if let Some(program) = program
            && let Err(error) = program.detach()
        {
            if let Err(lost) = joined {
                tracing::warn!("{lost}");
            }
            return Err(error.into());
        }
        tracing::info!("eBPF stopped");
        joined
    }

    /// Records why the firewall, or a part of it, is not in place and when it is tried again; the status says so until a
    /// start passes. An empty reason clears it.
    pub fn set_down(&self, reason: &str, next_try: Timestamp) {
        *lock(&self.inner.down) = (!reason.is_empty()).then(|| Down {
            reason: reason.to_owned(),
            next_try,
        });
    }

    /// Whether the maps are there: after a [`bring_up`](Self::bring_up) that passed, until the next
    /// [`take_down`](Self::take_down).
    pub fn is_running(&self) -> bool {
        self.inner.running.load(Ordering::Acquire)
    }
}

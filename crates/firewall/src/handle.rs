//! The handle the rest of the agent holds: it locks the maps and hands each request to the module that knows it.

use std::{
    net::SocketAddr,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use wafio_host_bpf::{FirewallMaps, FirewallProgram, MapError, ObjectFeatures, TcHooks};
use wafio_host_geo::{CountryCode, CountryDb};
use wafio_host_model::{
    RecentPage,
    firewall::{
        AllowlistEntry, ApplyReport, BlocklistEntry, DesiredState, FeatureSet, FirewallEvent,
        FirewallMetrics, FirewallSnapshot, FullConfig, GeoMode, ListChange, ListOutcome,
        PortPolicyConfig, PortPolicySnapshot,
    },
};

use crate::{
    ApplyError, Background, BandwidthRow, Connection, FirewallStatus, GeoPolicy, LocalError,
    RuleHits, Settings, StartError, StopError, apply,
    clock::Now,
    config,
    dataplane::{Dataplane, Host},
    endpoints,
    events::EventStore,
    geo_maps, geo_sync,
    list_maps::List,
    listing::{self, DEFAULT_ENTRIES, DEFAULT_ROWS, or_default},
    local_change,
    map_usage::Usage,
    metrics::{self, Readings},
    port_rules, prune,
    ranges::{self, Looked},
    snapshot,
    ssh_ports::SshPorts,
    status_report::{self, Attached, Surroundings, xdp_mode_name},
    subnets,
};

#[cfg(test)]
mod tests;

const METRICS_PERIOD: Duration = Duration::from_secs(1);
/// The maps are counted on every 30th reading of the metrics.
const READINGS_PER_SAMPLE: u64 = 30;
const ENRICH_PERIOD: Duration = Duration::from_secs(10);
/// The flows one enrichment looks at.
const ENRICHED_FLOWS: usize = 2000;

/// The running firewall. Clones share it.
#[derive(Clone)]
pub struct Firewall {
    inner: Arc<Inner>,
}

struct Inner {
    /// `None` once stopped, and in tests, which drive the maps without a kernel.
    program: Mutex<Option<FirewallProgram>>,
    // shortcut: one lock for every map and walk; give the reads their own if a large walk delays the local API.
    dataplane: Mutex<Dataplane>,
    settings: Settings,
    geo: Option<CountryDb>,
    features: FeatureSet,
    attached: Option<Attached>,
    running: AtomicBool,
    /// As last read from the kernel; `status` takes them from here, so it never asks netlink.
    hooks: Mutex<TcHooks>,
    events: Arc<EventStore>,
    readings: Mutex<Readings>,
    usage: Mutex<Usage>,
    looked: Mutex<Looked>,
    ssh: SshPorts,
}

/// Nothing under these locks panics by design; if something did, the maps are as a failed write leaves them.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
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

/// What a start still needs after the attach and can fail at. The reader is started last: nothing after it fails.
fn bring_up(
    program: &mut FirewallProgram,
    store: &Arc<EventStore>,
) -> Result<(FirewallMaps, Background), StartError> {
    let mut maps = program.take_maps()?;
    write_startup(&mut maps);
    let mut background = Background::new().map_err(StartError::Reader)?;
    match program.take_events() {
        Ok(events) => background
            .read_events(events, Arc::clone(store))
            .map_err(StartError::Reader)?,
        Err(error) => {
            tracing::warn!("WARN: no firewall events: {error}");
            store.end(error);
        }
    }
    Ok((maps, background))
}

impl Firewall {
    /// Attaches the program, writes [`FullConfig::startup`] and starts the reader and the jobs, which need a tokio
    /// runtime. Call from `spawn_blocking`, never from an async task.
    pub fn start(
        mut program: FirewallProgram,
        settings: Settings,
        geo: Option<CountryDb>,
    ) -> Result<(Self, Background), StartError> {
        let report = program.attach(&settings.interface, settings.xdp_mode)?;
        let store = Arc::new(EventStore::new());
        // Dropping the program leaves legacy TC filters on the interface, so a start that fails now detaches.
        let (maps, background) = match bring_up(&mut program, &store) {
            Ok(up) => up,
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
            unfiltered: report.xdp_unfiltered,
        };
        let firewall = Self::new(
            maps,
            settings,
            geo,
            features,
            Some(attached),
            Some(program),
            store,
        );
        firewall.start_jobs(&background);
        let settings = &firewall.inner.settings;
        tracing::info!(
            "eBPF started: iface={} (idx {}) xdp={} pin={}",
            settings.interface,
            report.interface_index,
            xdp_mode_name(settings.xdp_mode),
            settings.pin_dir.display()
        );
        Ok((firewall, background))
    }

    /// A firewall that is not attached and runs no job.
    #[cfg(any(test, feature = "fake"))]
    pub fn from_maps(maps: FirewallMaps, settings: Settings, geo: Option<CountryDb>) -> Self {
        let features = features_of_maps(&maps);
        let store = Arc::new(EventStore::new());
        Self::new(maps, settings, geo, features, None, None, store)
    }

    fn new(
        maps: FirewallMaps,
        settings: Settings,
        geo: Option<CountryDb>,
        features: FeatureSet,
        attached: Option<Attached>,
        program: Option<FirewallProgram>,
        events: Arc<EventStore>,
    ) -> Self {
        let running = AtomicBool::new(attached.is_some());
        // An attach puts both on their hooks or fails.
        let hooks = Mutex::new(TcHooks {
            ingress: attached.is_some(),
            egress: attached.is_some(),
        });
        Self {
            inner: Arc::new(Inner {
                program: Mutex::new(program),
                dataplane: Mutex::new(Dataplane::new(maps)),
                settings,
                geo,
                features,
                attached,
                running,
                hooks,
                events,
                readings: Mutex::default(),
                usage: Mutex::default(),
                looked: Mutex::default(),
                ssh: SshPorts::default(),
            }),
        }
    }

    fn start_jobs(&self, background: &Background) {
        let firewall = self.clone();
        background.every(METRICS_PERIOD, move |run| firewall.read_counters(run));
        if self.inner.geo.is_some() {
            let firewall = self.clone();
            background.every(ENRICH_PERIOD, move |_| firewall.enrich_countries());
        }
    }

    /// One tick of the metrics job: frees idle detection state, counts the maps now and then, and reads the counters.
    fn read_counters(&self, run: u64) {
        let now = Now::read();
        if run.is_multiple_of(READINGS_PER_SAMPLE) {
            self.read_hooks();
        }
        let mut dataplane = lock(&self.inner.dataplane);
        if let Err(error) = prune::prune(&mut dataplane.maps, now.ktime) {
            tracing::warn!("detection state cleanup: {error}");
        }
        if run.is_multiple_of(READINGS_PER_SAMPLE) {
            let refused = dataplane.jail.refused;
            let sizes = &self.inner.settings.sizes;
            lock(&self.inner.usage).sample(&dataplane.maps, sizes, refused, now);
        }
        if let Ok(reading) = metrics::read(&dataplane.maps) {
            lock(&self.inner.readings).take(reading, Instant::now(), now.wall);
        }
    }

    /// Looks up the countries of the sources of open flows, and keeps the interface subnets current in allow mode.
    fn enrich_countries(&self) {
        let Some(database) = &self.inner.geo else {
            return;
        };
        if !self.running() {
            return;
        }
        // The subnets change with DHCP. The kernel is asked without the lock; a failed read keeps the table.
        let allow = lock(&self.inner.dataplane).geo.mode == GeoMode::Allow;
        if allow {
            let interface = &self.inner.settings.interface;
            let refreshed = subnets::of_interface(interface)
                .map_err(|error| format!("{interface}: {error}"))
                .and_then(|found| {
                    geo_sync::set_local_subnets(&mut lock(&self.inner.dataplane).maps, &found)
                });
            if let Err(error) = refreshed {
                tracing::warn!("geoip enricher: attached interface subnets not refreshed: {error}");
            }
        }
        let mut dataplane = lock(&self.inner.dataplane);
        let Ok(flows) = listing::connections(&dataplane.maps, Now::read(), ENRICHED_FLOWS) else {
            return;
        };
        let sources = flows.iter().map(|flow| flow.src_ip);
        let mut looked = lock(&self.inner.looked);
        let added = ranges::enrich(&mut dataplane.maps, &mut looked, database, sources);
        if added > 0 {
            tracing::info!(
                "geoip enricher: pushed {added} new IP\u{2192}country entries to eBPF map"
            );
        }
    }

    fn running(&self) -> bool {
        self.inner.running.load(Ordering::Acquire)
    }

    /// The TC hooks as the kernel has them now; a failed lookup counts as gone. It blocks on netlink.
    fn read_hooks(&self) -> TcHooks {
        let read = lock(&self.inner.program)
            .as_ref()
            .map(FirewallProgram::tc_hooks);
        let mut hooks = lock(&self.inner.hooks);
        if let Some(read) = read {
            *hooks = read.unwrap_or_else(|error| {
                tracing::warn!("read the TC hooks: {error}");
                TcHooks::default()
            });
        }
        *hooks
    }

    fn host(&self) -> Host<'_> {
        let running = self.running();
        let egress_hook = running && self.read_hooks().egress;
        let mut features = self.inner.features;
        // Both need the egress program on its hook.
        if running && !egress_hook {
            features.egress_ipv6 = false;
            features.lockout_exemptions = false;
        }
        Host {
            features,
            egress_hook,
            interface: &self.inner.settings.interface,
            control_plane_port: self.inner.settings.control_plane_port,
            ssh_ports: self.ssh_ports(),
        }
    }

    /// Returns the endpoints pinned: none when the object lacks the map.
    pub fn pin_control_plane(
        &self,
        endpoints: &[SocketAddr],
    ) -> Result<Vec<SocketAddr>, ApplyError> {
        let mut dataplane = lock(&self.inner.dataplane);
        let pinned = endpoints::pin(&mut dataplane.maps, endpoints)?;
        if let Some(first) = pinned.first() {
            dataplane.control_plane_port = first.port();
        }
        Ok(pinned)
    }

    /// Ignores `trace_config`. After an error other than a refusal the caller restores its snapshot. Call from
    /// `spawn_blocking`, never from an async task: the egress hook is asked over netlink.
    pub fn apply(&self, state: &DesiredState) -> Result<ApplyReport, ApplyError> {
        let host = self.host();
        let countries = apply::countries(&host, state, self.inner.geo.as_ref());
        let mut dataplane = lock(&self.inner.dataplane);
        apply::apply(&mut dataplane, &host, state, countries)
    }

    /// A local change made between this and a [`Firewall::restore`] of it is undone by the restore.
    pub fn snapshot(&self) -> Result<FirewallSnapshot, MapError> {
        snapshot::capture(&mut lock(&self.inner.dataplane)).map(FirewallSnapshot::new)
    }

    /// Writes back what [`Firewall::snapshot`] read. It goes on past a failed write and reports them all.
    pub fn restore(&self, snapshot: FirewallSnapshot) -> Result<(), ApplyError> {
        let saved = snapshot
            .into_inner::<snapshot::Saved>()
            .ok_or(ApplyError::ForeignSnapshot)?;
        snapshot::restore(&mut lock(&self.inner.dataplane), saved)
            .map_err(|failures| ApplyError::Invalid(failures.join("; ")))
    }

    /// Call from `spawn_blocking`, as [`apply`](Self::apply).
    pub fn change_list(&self, change: ListChange) -> Result<ListOutcome, LocalError> {
        let host = self.host();
        let mut dataplane = lock(&self.inner.dataplane);
        local_change::change(&mut dataplane, &host, &change)
    }

    pub fn config(&self) -> Result<FullConfig, MapError> {
        config::read(&lock(&self.inner.dataplane).maps)
    }

    fn blocks(&self, list: List, limit: usize) -> Result<Vec<BlocklistEntry>, MapError> {
        let maps = &mut lock(&self.inner.dataplane).maps;
        let limit = or_default(limit, DEFAULT_ENTRIES);
        Ok(listing::blocklist(maps, list, Now::read(), limit)?)
    }

    /// A limit of 0 is 1000.
    pub fn blocklist(&self, limit: usize) -> Result<Vec<BlocklistEntry>, MapError> {
        self.blocks(List::Block, limit)
    }

    /// A limit of 0 is 1000.
    pub fn allowlist(&self, limit: usize) -> Result<Vec<AllowlistEntry>, MapError> {
        let maps = &mut lock(&self.inner.dataplane).maps;
        let limit = or_default(limit, DEFAULT_ENTRIES);
        Ok(listing::allowlist(maps, Now::read(), limit)?)
    }

    /// A limit of 0 is 1000.
    pub fn egress_blocklist(&self, limit: usize) -> Result<Vec<BlocklistEntry>, MapError> {
        self.blocks(List::Egress, limit)
    }

    pub fn port_policies(&self) -> Result<PortPolicySnapshot, MapError> {
        listing::port_policies(&lock(&self.inner.dataplane).maps, Now::read())
    }

    pub fn geo_policy(&self) -> Result<GeoPolicy, MapError> {
        let dataplane = lock(&self.inner.dataplane);
        let text = |codes: &[CountryCode]| codes.iter().map(CountryCode::to_string).collect();
        let mode = geo_sync::live_mode(&dataplane.maps);
        let blocked = geo_maps::blocked(&dataplane.maps)?;
        Ok(GeoPolicy {
            mode,
            blocked: text(&blocked),
            allowed: if mode == GeoMode::Allow {
                text(&dataplane.geo.countries)
            } else {
                Vec::new()
            },
        })
    }

    pub fn status(&self) -> FirewallStatus {
        let inner = &self.inner;
        let hooks = *lock(&inner.hooks);
        let around = Surroundings {
            settings: &inner.settings,
            sizes: &inner.settings.sizes,
            attached: inner.attached.as_ref(),
            running: self.running(),
            hooks,
            features: inner.features,
            counters: inner.events.counters(),
            queue_depth: inner.events.pending(),
            events_ended: inner.events.ended(),
        };
        let mut dataplane = lock(&inner.dataplane);
        let usage = lock(&inner.usage);
        status_report::report(&mut dataplane, &around, &usage, Now::read())
    }

    /// The last reading of the job, or the counters as they are now.
    pub fn metrics(&self) -> Result<FirewallMetrics, MapError> {
        if let Some(reading) = lock(&self.inner.readings).latest() {
            return Ok(reading);
        }
        let mut reading = metrics::read(&lock(&self.inner.dataplane).maps)?;
        reading.timestamp = Now::read().wall;
        Ok(reading)
    }

    /// The last reading of the job, `None` before the first. It never looks at the maps, so it does not wait for a
    /// change that is under way.
    pub fn last_metrics(&self) -> Option<FirewallMetrics> {
        lock(&self.inner.readings).latest()
    }

    /// One tick of the metrics job, for tests that run none.
    #[cfg(any(test, feature = "fake"))]
    pub fn poll_counters(&self) {
        self.read_counters(1);
    }

    /// At most `limit` open flows (0 is 100).
    pub fn connections(&self, limit: usize) -> Result<Vec<Connection>, MapError> {
        let dataplane = lock(&self.inner.dataplane);
        let limit = or_default(limit, DEFAULT_ROWS);
        listing::connections(&dataplane.maps, Now::read(), limit)
    }

    /// At most `limit` sources (0 is 100).
    pub fn bandwidth(&self, limit: usize) -> Result<Vec<BandwidthRow>, MapError> {
        let dataplane = lock(&self.inner.dataplane);
        listing::bandwidth(&dataplane.maps, or_default(limit, DEFAULT_ROWS))
    }

    pub fn rule_hits(&self) -> RuleHits {
        let mut dataplane = lock(&self.inner.dataplane);
        listing::rule_hits(&mut dataplane.maps, Now::read())
    }

    /// Takes events from the send queue, oldest first.
    pub fn drain_events(&self, limit: usize, out: &mut Vec<FirewallEvent>) {
        self.inner.events.drain(limit, out);
    }

    /// Leaves the send queue alone. `after` is the `last` of the page before.
    pub fn recent_events(
        &self,
        after: Option<u64>,
        limit: usize,
    ) -> RecentPage<Arc<FirewallEvent>> {
        self.inner.events.recent(after, limit)
    }

    pub fn pending_events(&self) -> usize {
        self.inner.events.pending()
    }

    /// The names the host info announces, such as `geo_allow`.
    pub fn features(&self) -> Vec<&'static str> {
        let features = self.inner.features;
        let mut names = Vec::new();
        if features.geo_allow && self.inner.geo.is_some() {
            names.push("geo_allow");
        }
        if features.allowlist_ports {
            names.push("allowlist_ports");
        }
        names
    }

    /// Empty when no listener of sshd was found.
    pub fn ssh_ports(&self) -> Vec<u16> {
        self.inner.ssh.get()
    }

    /// Detaches the programs. Other clones keep their reads until they drop. Call from `spawn_blocking`, never from an
    /// async task: it waits for the jobs with `Handle::current().block_on(..)`.
    pub fn stop(self, background: Background) -> Result<(), StopError> {
        tracing::info!("stopping eBPF on {} …", self.inner.settings.interface);
        let joined = background.stop();
        self.inner.running.store(false, Ordering::Release);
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
}

const _: () = {
    const fn shared<T: Send + Sync>() {}
    const fn sent<T: Send>() {}
    shared::<Firewall>();
    sent::<Background>();
};

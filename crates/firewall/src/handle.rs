//! The handle the rest of the agent holds: it locks the maps and hands each request to the module that knows it.

use std::{
    net::SocketAddr,
    path::Path,
    sync::{Arc, Mutex, MutexGuard, PoisonError, atomic::AtomicBool},
    time::{Duration, Instant},
};

use wafio_host_bpf::{FirewallMaps, FirewallProgram, MapError, TcHooks};
use wafio_host_geo::{CountryCode, CountryDb};
use wafio_host_model::{
    RecentPage,
    firewall::{
        AllowlistEntry, ApplyReport, BlocklistEntry, DesiredState, FeatureSet, FirewallEvent,
        FirewallMetrics, FirewallSnapshot, FullConfig, GeoMode, IpEntry, ListChange, ListOutcome,
        PortPolicySnapshot,
    },
};

use crate::{
    ApplyError, BandwidthRow, Connection, FirewallStatus, GeoPolicy, LocalError, RuleHits,
    Settings,
    agent_users::AgentUsers,
    apply,
    background::Background,
    clock::Now,
    config,
    dataplane::{Dataplane, Host},
    endpoints,
    error::{NOT_RUNNING, not_running},
    events::EventStore,
    geo_maps, geo_sync,
    lifecycle::{Down, Up},
    list_maps::List,
    listing::{self, DEFAULT_ENTRIES, DEFAULT_ROWS, or_default},
    local_change,
    metrics::{self, Readings},
    prune, ranges, snapshot,
    ssh_ports::SshPorts,
    status_report::{self, Attached, Surroundings},
    subnets,
};

#[cfg(test)]
mod tests;

const METRICS_PERIOD: Duration = Duration::from_secs(1);
/// The maps are counted on every 30th reading of the metrics.
const READINGS_PER_SAMPLE: u64 = 30;
/// The users the agents run as are read on every 60th.
const READINGS_PER_USERS: u64 = 60;
const ENRICH_PERIOD: Duration = Duration::from_secs(10);
/// The flows one enrichment looks at.
const ENRICHED_FLOWS: usize = 2000;

/// The firewall of this host, up or down. Clones share it.
#[derive(Clone)]
pub struct Firewall {
    pub(crate) inner: Arc<Inner>,
}

pub(crate) struct Inner {
    pub settings: Settings,
    geo: Option<CountryDb>,
    /// `None` while down, and in tests, which drive the maps without a kernel.
    pub program: Mutex<Option<FirewallProgram>>,
    /// The maps and what came with them; `None` while down.
    // shortcut: one lock for every map and walk; give the reads their own if a large walk delays the local API.
    pub up: Mutex<Option<Up>>,
    /// Held while the firewall comes up or goes down.
    pub background: Mutex<Option<Background>>,
    pub running: AtomicBool,
    pub down: Mutex<Option<Down>>,
    /// As last read from the kernel; `status` takes them from here, so it never asks netlink.
    pub hooks: Mutex<TcHooks>,
    pub events: Arc<EventStore>,
    pub readings: Mutex<Readings>,
    agent_users: Mutex<AgentUsers>,
    ssh: SshPorts,
}

/// Nothing under these locks panics by design; if something did, the maps are as a failed write leaves them.
pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Firewall {
    /// A firewall that is down until [`bring_up`](Self::bring_up). Without a country database it takes no country
    /// rules.
    pub fn new(settings: Settings, geo: Option<CountryDb>) -> Self {
        Self {
            inner: Arc::new(Inner {
                settings,
                geo,
                program: Mutex::default(),
                up: Mutex::default(),
                background: Mutex::default(),
                running: AtomicBool::new(false),
                down: Mutex::default(),
                hooks: Mutex::default(),
                events: Arc::new(EventStore::new()),
                readings: Mutex::default(),
                agent_users: Mutex::default(),
                ssh: SshPorts::default(),
            }),
        }
    }

    fn with_up<T>(&self, work: impl FnOnce(&mut Up) -> T) -> Option<T> {
        lock(&self.inner.up).as_mut().map(work)
    }

    /// `work` on the maps, an error while the firewall is down.
    fn read<T>(
        &self,
        work: impl FnOnce(&mut Dataplane) -> Result<T, MapError>,
    ) -> Result<T, MapError> {
        self.with_up(|up| work(&mut up.dataplane))
            .unwrap_or_else(|| Err(not_running()))
    }

    /// The jobs hold no handle, so the last clone to go ends them.
    pub(crate) fn start_jobs(&self, background: &Background) {
        let weak = Arc::downgrade(&self.inner);
        background.every(METRICS_PERIOD, move |run| {
            if let Some(inner) = weak.upgrade() {
                Firewall { inner }.read_counters(run);
            }
        });
        if self.inner.geo.is_some() {
            let weak = Arc::downgrade(&self.inner);
            background.every(ENRICH_PERIOD, move |_| {
                if let Some(inner) = weak.upgrade() {
                    Firewall { inner }.enrich_countries();
                }
            });
        }
    }

    /// One tick of the metrics job: frees idle detection state, counts the maps and reads the users of the agents now and
    /// then, and reads the counters.
    fn read_counters(&self, run: u64) {
        let now = Now::read();
        if run.is_multiple_of(READINGS_PER_SAMPLE) {
            self.read_hooks();
        }
        self.with_up(|up| {
            let dataplane = &mut up.dataplane;
            if let Err(error) = prune::prune(&mut dataplane.maps, &mut dataplane.prune, now.ktime) {
                tracing::warn!("detection state cleanup: {error}");
            }
            if run.is_multiple_of(READINGS_PER_SAMPLE) {
                let sizes = &self.inner.settings.sizes;
                up.usage
                    .sample(&dataplane.maps, sizes, dataplane.jail.refused, now);
            }
            if run.is_multiple_of(READINGS_PER_USERS) {
                self.write_agent_users(
                    &mut dataplane.maps,
                    Path::new("/proc"),
                    Path::new("/etc/passwd"),
                );
            }
            if let Ok(reading) = metrics::read(&dataplane.maps) {
                lock(&self.inner.readings).take(reading, Instant::now(), now.wall);
            }
        });
    }

    pub(crate) fn write_agent_users(
        &self,
        maps: &mut FirewallMaps,
        proc_root: &Path,
        passwd: &Path,
    ) {
        lock(&self.inner.agent_users).refresh(maps, proc_root, passwd);
    }

    /// Reads which users the agents run as and writes them for the pass to the control plane.
    pub fn refresh_agent_users(&self) {
        self.with_up(|up| {
            let maps = &mut up.dataplane.maps;
            self.write_agent_users(maps, Path::new("/proc"), Path::new("/etc/passwd"));
        });
    }

    /// Looks up the countries of the sources of open flows, and keeps the interface subnets current in allow mode.
    fn enrich_countries(&self) {
        let Some(database) = &self.inner.geo else {
            return;
        };
        let allow = self.with_up(|up| {
            let allow = up.dataplane.geo.mode == GeoMode::Allow;
            up.attached.is_some().then_some(allow)
        });
        let Some(allow) = allow.flatten() else {
            return;
        };
        // The subnets change with DHCP. The kernel is asked without the lock; a failed read keeps the table.
        if allow {
            let interface = &self.inner.settings.interface;
            let refreshed = subnets::of_interface(interface)
                .map_err(|error| format!("{interface}: {error}"))
                .and_then(|found| {
                    self.with_up(|up| geo_sync::set_local_subnets(&mut up.dataplane.maps, &found))
                        .unwrap_or(Ok(()))
                });
            if let Err(error) = refreshed {
                tracing::warn!("geoip enricher: attached interface subnets not refreshed: {error}");
            }
        }
        self.with_up(|up| {
            let maps = &mut up.dataplane.maps;
            let Ok(flows) = listing::connections(maps, Now::read(), ENRICHED_FLOWS) else {
                return;
            };
            let sources = flows.iter().map(|flow| flow.src_ip);
            let added = ranges::enrich(maps, &mut up.looked, database, sources);
            if added > 0 {
                tracing::info!(
                    "geoip enricher: pushed {added} new IP\u{2192}country entries to eBPF map"
                );
            }
        });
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

    /// `None` while the firewall is down.
    fn host(&self) -> Option<Host<'_>> {
        let (attached, mut features) = self.with_up(|up| (up.attached.is_some(), up.features))?;
        let egress_hook = attached && self.read_hooks().egress;
        // Both need the egress program on its hook.
        if attached && !egress_hook {
            features.egress_ipv6 = false;
            features.lockout_exemptions = false;
        }
        Some(Host {
            features,
            egress_hook,
            interface: &self.inner.settings.interface,
            control_plane_port: self.inner.settings.control_plane_port,
            ssh_ports: self.ssh_ports(),
        })
    }

    /// Returns the endpoints pinned: none when the object lacks the map.
    pub fn pin_control_plane(
        &self,
        endpoints: &[SocketAddr],
    ) -> Result<Vec<SocketAddr>, ApplyError> {
        self.with_up(|up| {
            let dataplane = &mut up.dataplane;
            let pinned = endpoints::pin(&mut dataplane.maps, endpoints)?;
            if let Some(first) = pinned.first() {
                dataplane.control_plane_port = first.port();
            }
            Ok(pinned)
        })
        .unwrap_or_else(|| Err(ApplyError::Invalid(NOT_RUNNING.to_owned())))
    }

    /// Ignores `trace_config`. After an error other than a refusal the caller restores its snapshot. Call from
    /// `spawn_blocking`, never from an async task: the egress hook is asked over netlink.
    pub fn apply(&self, state: &DesiredState) -> Result<ApplyReport, ApplyError> {
        let down = || ApplyError::Invalid(NOT_RUNNING.to_owned());
        let host = self.host().ok_or_else(down)?;
        let countries = apply::countries(&host, state, self.inner.geo.as_ref());
        self.with_up(|up| apply::apply(&mut up.dataplane, &host, state, countries))
            .unwrap_or_else(|| Err(down()))
    }

    /// A local change made between this and a [`Firewall::restore`] of it is undone by the restore.
    pub fn snapshot(&self) -> Result<FirewallSnapshot, MapError> {
        self.read(|dataplane| snapshot::capture(dataplane).map(FirewallSnapshot::new))
    }

    /// Writes back what [`Firewall::snapshot`] read. It goes on past a failed write and reports them all.
    pub fn restore(&self, snapshot: FirewallSnapshot) -> Result<(), ApplyError> {
        let saved = snapshot
            .into_inner::<snapshot::Saved>()
            .ok_or(ApplyError::ForeignSnapshot)?;
        self.with_up(|up| {
            snapshot::restore(&mut up.dataplane, saved)
                .map_err(|failures| ApplyError::Invalid(failures.join("; ")))
        })
        .unwrap_or_else(|| Err(ApplyError::Invalid(NOT_RUNNING.to_owned())))
    }

    /// Call from `spawn_blocking`, as [`apply`](Self::apply).
    pub fn change_list(&self, change: ListChange) -> Result<ListOutcome, LocalError> {
        let down = || LocalError::Map(not_running());
        let host = self.host().ok_or_else(down)?;
        self.with_up(|up| local_change::change(&mut up.dataplane, &host, &change))
            .unwrap_or_else(|| Err(down()))
    }

    /// The `Jail` change of the jail token: it never ends a jail earlier than it would end without it, and a full jail
    /// gives up what that token pushed longest ago.
    pub fn push_to_jail(&self, entries: Vec<IpEntry>) -> Result<ListOutcome, LocalError> {
        self.with_up(|up| local_change::push_jail(&mut up.dataplane, entries))
            .unwrap_or_else(|| Err(LocalError::Map(not_running())))
    }

    /// Copies the connections the host forwards into the connection table, until `deadline`.
    // shortcut: copies nothing yet, so a restart drops what the policy does not let open anew.
    pub fn take_over_forwarded(&self, _deadline: Instant) {}

    pub fn config(&self) -> Result<FullConfig, MapError> {
        self.read(|dataplane| config::read(&dataplane.maps))
    }

    fn blocks(&self, list: List, limit: usize) -> Result<Vec<BlocklistEntry>, MapError> {
        self.read(|dataplane| {
            let limit = or_default(limit, DEFAULT_ENTRIES);
            Ok(listing::blocklist(
                &mut dataplane.maps,
                list,
                Now::read(),
                limit,
            )?)
        })
    }

    /// A limit of 0 is 1000.
    pub fn blocklist(&self, limit: usize) -> Result<Vec<BlocklistEntry>, MapError> {
        self.blocks(List::Block, limit)
    }

    /// A limit of 0 is 1000.
    pub fn allowlist(&self, limit: usize) -> Result<Vec<AllowlistEntry>, MapError> {
        self.read(|dataplane| {
            let limit = or_default(limit, DEFAULT_ENTRIES);
            Ok(listing::allowlist(&mut dataplane.maps, Now::read(), limit)?)
        })
    }

    /// A limit of 0 is 1000.
    pub fn egress_blocklist(&self, limit: usize) -> Result<Vec<BlocklistEntry>, MapError> {
        self.blocks(List::Egress, limit)
    }

    pub fn port_policies(&self) -> Result<PortPolicySnapshot, MapError> {
        self.read(|dataplane| listing::port_policies(&dataplane.maps, Now::read()))
    }

    pub fn geo_policy(&self) -> Result<GeoPolicy, MapError> {
        self.read(|dataplane| {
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
        })
    }

    fn surroundings<'a>(
        &'a self,
        features: FeatureSet,
        attached: Option<&'a Attached>,
        hooks: TcHooks,
    ) -> Surroundings<'a> {
        let inner = &self.inner;
        Surroundings {
            settings: &inner.settings,
            sizes: &inner.settings.sizes,
            attached,
            running: attached.is_some(),
            hooks,
            features,
            counters: inner.events.counters(),
            queue_depth: inner.events.pending(),
            events_ended: inner.events.ended(),
        }
    }

    pub fn status(&self) -> FirewallStatus {
        let hooks = *lock(&self.inner.hooks);
        let mut status = match lock(&self.inner.up).as_mut() {
            Some(up) => {
                let around = self.surroundings(up.features, up.attached.as_ref(), hooks);
                status_report::report(&mut up.dataplane, &around, &up.usage, Now::read())
            }
            None => status_report::stopped(&self.surroundings(FeatureSet::default(), None, hooks)),
        };
        if let Some(down) = lock(&self.inner.down).as_ref() {
            let interface = &self.inner.settings.interface;
            let up = self.is_running();
            status_report::add_down(&mut status, &down.reason, down.next_try, interface, up);
        }
        status
    }

    /// The last reading of the job, or the counters as they are now.
    pub fn metrics(&self) -> Result<FirewallMetrics, MapError> {
        if let Some(reading) = lock(&self.inner.readings).latest() {
            return Ok(reading);
        }
        let mut reading = self.read(|dataplane| metrics::read(&dataplane.maps))?;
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
        self.read(|dataplane| {
            let limit = or_default(limit, DEFAULT_ROWS);
            listing::connections(&dataplane.maps, Now::read(), limit)
        })
    }

    /// At most `limit` sources (0 is 100).
    pub fn bandwidth(&self, limit: usize) -> Result<Vec<BandwidthRow>, MapError> {
        self.read(|dataplane| listing::bandwidth(&dataplane.maps, or_default(limit, DEFAULT_ROWS)))
    }

    pub fn rule_hits(&self) -> RuleHits {
        self.with_up(|up| listing::rule_hits(&mut up.dataplane.maps, Now::read()))
            .unwrap_or_default()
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

    /// The names the host info announces, such as `geo_allow`; none while down.
    pub fn features(&self) -> Vec<&'static str> {
        let Some(features) = self.with_up(|up| up.features) else {
            return Vec::new();
        };
        let announced = [
            (features.geo_allow && self.inner.geo.is_some(), "geo_allow"),
            (features.allowlist_ports, "allowlist_ports"),
            (features.other_protocols, "other_protocols"),
            (features.control_plane_egress, "control_plane_egress"),
        ];
        announced
            .into_iter()
            .filter_map(|(there, name)| there.then_some(name))
            .collect()
    }

    /// Empty when no listener of sshd was found.
    pub fn ssh_ports(&self) -> Vec<u16> {
        self.inner.ssh.get()
    }
}

const _: () = {
    const fn shared<T: Send + Sync>() {}
    shared::<Firewall>();
};

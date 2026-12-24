//! The hosts the golden files describe, without a kernel: maps in memory and fixed readings.

use std::{
    net::IpAddr,
    sync::{Arc, Mutex},
};

use wafio_host_bpf::{
    FirewallMaps, HostMemory, MapError, MapSizes, MemorySource, ScaleSource, XdpMode,
    fake::{firewall_maps, trace_maps},
};
use wafio_host_enforce::{EnforceSettings, Enforcer, KillOutcome, LsmState, Signals};
use wafio_host_firewall::{
    BandwidthRow, Connection, Firewall, FirewallStatus, GeoPolicy, LocalError, Settings,
};
use wafio_host_model::{
    RecentPage, RecentRing, Timestamp,
    firewall::{
        AllowlistEntry, BlocklistEntry, FirewallEvent, FirewallMetrics, FullConfig, GeoMode,
        ListChange, ListOutcome, PortPolicyConfig, PortPolicySnapshot,
    },
    trace::{ActivityOutcome, Category, EnforcementPolicy, Severity, TraceConfig, TraceEvent},
};
use wafio_host_protect::{Background, ProcessRef, ProtectSettings, ProtectedSet};
use wafio_host_trace::{RecentQuery, TraceStats, TraceStatus};

use crate::sources::{HostFirewall, Read, Tracer};

/// 2025-01-02T03:04:05Z.
const AT: i64 = 1_735_787_045_000_000_000;
const NO_PREFIX_LISTS: &str = "the attached XDP object predates prefix IP lists (wafio_allow4/wafio_block4); update the eBPF objects with the agent";

pub(crate) fn settings() -> Settings {
    Settings {
        interface: "eth0".to_owned(),
        xdp_mode: XdpMode::Auto,
        pin_dir: "/sys/fs/bpf/wafio".into(),
        sizes: map_sizes(),
        control_plane_port: 0,
    }
}

pub(crate) fn map_sizes() -> MapSizes {
    MapSizes {
        scale: 1.0,
        source: ScaleSource::Auto,
        memory: HostMemory {
            bytes: 1 << 30,
            source: MemorySource::Meminfo,
        },
        possible_cpus: 2,
        maps: Vec::new(),
        warning: None,
    }
}

/// The maps of an old object: no prefix allowlist, no geo allow mode, no exemptions.
fn old_object() -> FirewallMaps {
    FirewallMaps {
        allow6: None,
        geo_config: None,
        cp_endpoints: None,
        egress_subnet6: None,
        ..firewall_maps()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    Stopped,
    /// Running with no map loaded, fixed metrics and two events.
    NoMaps,
    /// As [`Mode::NoMaps`], with geo allow mode in force.
    GeoAllow,
    /// The real firewall over maps in memory, taken as running.
    Live,
}

pub(crate) struct FakeFirewall {
    mode: Mode,
    real: Firewall,
    pub events: Arc<Mutex<RecentRing<Arc<FirewallEvent>>>>,
}

impl FakeFirewall {
    pub fn new(mode: Mode) -> Self {
        let maps = if mode == Mode::Live {
            firewall_maps()
        } else {
            old_object()
        };
        let firewall = Self::over(mode, maps, 100);
        if matches!(mode, Mode::NoMaps | Mode::GeoAllow) {
            firewall.push(blocklist_drop());
            firewall.push(geo_drop());
        }
        firewall
    }

    pub fn over(mode: Mode, maps: FirewallMaps, ring: usize) -> Self {
        Self {
            mode,
            real: Firewall::from_maps(maps, settings(), None),
            events: Arc::new(Mutex::new(RecentRing::new(ring))),
        }
    }

    pub fn push(&self, event: FirewallEvent) {
        self.events.lock().expect("events").push(Arc::new(event));
    }

    fn read<T>(&self, live: impl FnOnce(&Firewall) -> Read<T>, missing: &str) -> Read<T> {
        match self.mode {
            Mode::Live => live(&self.real),
            _ => Err(missing.to_owned()),
        }
    }
}

impl HostFirewall for FakeFirewall {
    fn running(&self) -> bool {
        self.mode != Mode::Stopped
    }

    fn status(&self) -> FirewallStatus {
        let real = HostFirewall::status(&self.real);
        match self.mode {
            Mode::Stopped => real,
            Mode::Live => FirewallStatus {
                running: true,
                ..real
            },
            Mode::NoMaps | Mode::GeoAllow => FirewallStatus {
                running: true,
                interface: "eth0".to_owned(),
                interface_idx: 2,
                started_at: Timestamp::from_unix_nanos(AT),
                uptime_seconds: 5.0,
                config: Some(FullConfig::default()),
                port_policies: Some(PortPolicySnapshot::default()),
                geo_mode: "block",
                ..real
            },
        }
    }

    fn metrics(&self) -> Read<FirewallMetrics> {
        if self.mode == Mode::Live {
            return HostFirewall::metrics(&self.real);
        }
        Ok(FirewallMetrics {
            rx_packets: 10,
            rx_bytes: 1000,
            dropped_packets: 2,
            pps: 1.5,
            bps: 150.0,
            drop_rate_pct: 20.0,
            timestamp: Timestamp::from_unix_nanos(AT),
            ..FirewallMetrics::default()
        })
    }

    fn config(&self) -> Read<FullConfig> {
        self.read(HostFirewall::config, "config map not loaded")
    }

    fn blocklist(&self, limit: usize) -> Read<Vec<BlocklistEntry>> {
        self.read(|real| HostFirewall::blocklist(real, limit), NO_PREFIX_LISTS)
    }

    fn allowlist(&self, limit: usize) -> Read<Vec<AllowlistEntry>> {
        self.read(|real| HostFirewall::allowlist(real, limit), NO_PREFIX_LISTS)
    }

    fn egress_blocklist(&self, limit: usize) -> Read<Vec<BlocklistEntry>> {
        self.read(
            |real| HostFirewall::egress_blocklist(real, limit),
            "egress blocklist map not loaded",
        )
    }

    fn port_policies(&self) -> Read<PortPolicySnapshot> {
        self.read(HostFirewall::port_policies, "port policy map not loaded")
    }

    fn port_policy_config(&self) -> Read<PortPolicyConfig> {
        self.read(
            HostFirewall::port_policy_config,
            "port policy config map not loaded",
        )
    }

    fn geo_policy(&self) -> Read<GeoPolicy> {
        self.read(HostFirewall::geo_policy, "geo_blocked map not loaded")
    }

    fn connections(&self, limit: usize) -> Read<Vec<Connection>> {
        self.read(
            |real| HostFirewall::connections(real, limit),
            "conntrack map not loaded",
        )
    }

    fn bandwidth(&self, limit: usize) -> Read<Vec<BandwidthRow>> {
        self.read(
            |real| HostFirewall::bandwidth(real, limit),
            "bandwidth map not loaded",
        )
    }

    fn events(&self, after: Option<u64>, limit: usize) -> RecentPage<Arc<FirewallEvent>> {
        let events = self.events.lock().expect("events");
        events.page(after, limit, |_| true)
    }

    fn change(&self, change: ListChange) -> Result<ListOutcome, LocalError> {
        let failed = |errors: &[&str]| {
            Ok(ListOutcome {
                done: 0,
                errors: errors.iter().map(|&error| error.to_owned()).collect(),
                full: false,
            })
        };
        let unreadable = || Err(LocalError::Map(MapError::Missing("wafio_block4")));
        if self.mode == Mode::Live {
            return HostFirewall::change(&self.real, change);
        }
        match change {
            // What the real firewall settles before it reads a map that is not there.
            ListChange::AddAllowed(entries) if entries.iter().any(|e| !e.ports.is_empty()) => {
                HostFirewall::change(&self.real, ListChange::AddAllowed(entries))
            }
            ListChange::Jail(_) | ListChange::RemoveBlocked(_) => {
                HostFirewall::change(&self.real, change)
            }
            ListChange::SetCountries(_) if self.mode == Mode::GeoAllow => {
                Err(LocalError::GeoAllowActive)
            }
            ListChange::SetCountries(_) => failed(&["ID: geo_blocked map not loaded"]),
            ListChange::RemoveEgressBlocked(_) => {
                failed(&["192.0.2.9: egress blocklist map not loaded"])
            }
            _ => unreadable(),
        }
    }
}

fn event(src: &str, src_port: u16, dst_port: u16) -> FirewallEvent {
    let address = |text: &str| text.parse::<IpAddr>().expect("an address");
    FirewallEvent {
        timestamp: Timestamp::from_unix_nanos(AT),
        src_ip: address(src),
        dst_ip: address("198.51.100.1"),
        src_port,
        dst_port,
        proto: "TCP".into(),
        action: "drop".into(),
        reason: "blocklist".into(),
        tcp_flags: "".into(),
        icmp_type: None,
        pkt_len: 60,
        rule_id: 0,
        geo_mode: "",
    }
}

pub(crate) fn blocklist_drop() -> FirewallEvent {
    event("192.0.2.1", 40000, 22)
}

fn geo_drop() -> FirewallEvent {
    FirewallEvent {
        proto: "UDP".into(),
        reason: "geoblock".into(),
        pkt_len: 90,
        geo_mode: GeoMode::Block.as_str(),
        ..event("192.0.2.2", 0, 443)
    }
}

pub(crate) struct FakeTrace {
    pub events: Arc<Mutex<RecentRing<Arc<TraceEvent>>>>,
}

impl FakeTrace {
    pub fn with_ring(ring: usize) -> Self {
        Self {
            events: Arc::new(Mutex::new(RecentRing::new(ring))),
        }
    }

    /// Holding an `execve`, an `openat` and a `connect`.
    pub fn new() -> Self {
        let trace = Self::with_ring(100);
        for event in [execve(), openat(), connect()] {
            trace.push(event);
        }
        trace
    }

    pub fn push(&self, event: TraceEvent) {
        self.events.lock().expect("events").push(Arc::new(event));
    }
}

impl Tracer for FakeTrace {
    fn status(&self) -> TraceStatus {
        TraceStatus {
            termination_mode: "unsupported",
            forward_filter_digest: "of-the-control-plane".to_owned(),
            expected_probes: 101,
            queue_depth: 3,
            policies_total: 1,
            loss_window_sec: 3600,
            ringbuf_size_mb: 16,
            ..TraceStatus::default()
        }
    }

    fn stats(&self) -> TraceStats {
        TraceStats {
            buffer_total: 16 << 20,
            ..TraceStats::default()
        }
    }

    fn config(&self) -> Read<TraceConfig> {
        Err("trace config map not available".to_owned())
    }

    fn recent(&self, query: &RecentQuery) -> RecentPage<Arc<TraceEvent>> {
        let limit = match query.limit {
            0 => usize::MAX,
            limit => limit,
        };
        let events = self.events.lock().expect("events");
        events.page(query.after, limit, |event| {
            query
                .category
                .is_none_or(|category| event.category.intersects(category))
                && event.severity >= query.min_severity
        })
    }
}

fn trace_event(
    kind: u32,
    name: &'static str,
    category: Category,
    severity: Severity,
    pid: u32,
    comm: &str,
) -> TraceEvent {
    TraceEvent {
        activity_outcome: ActivityOutcome::Attempt,
        timestamp: Timestamp::from_unix_nanos(AT),
        pid,
        kind,
        name,
        category,
        severity,
        comm: comm.into(),
        ..TraceEvent::default()
    }
}

fn execve() -> TraceEvent {
    trace_event(1, "execve", Category::PROCESS, Severity::High, 101, "sh")
}

pub(crate) fn openat() -> TraceEvent {
    trace_event(3, "openat", Category::FILE, Severity::Info, 103, "cat")
}

fn connect() -> TraceEvent {
    trace_event(
        4,
        "connect",
        Category::NETWORK,
        Severity::Medium,
        104,
        "curl",
    )
}

pub(crate) struct NoSignals;

impl Signals for NoSignals {
    fn kill(&self, _process: ProcessRef<'_>) -> KillOutcome {
        KillOutcome::Failed("a test sends no signal".into())
    }

    fn supported(&self) -> bool {
        false
    }
}

/// An enforcer with one policy that has alerted once. Call inside a runtime, and keep the second value.
pub(crate) fn enforcer() -> (Enforcer, Background) {
    let agent_pid = std::process::id();
    let fake = trace_maps();
    let (protect, background) =
        ProtectedSet::start(ProtectSettings::default(), fake.protect, agent_pid)
            .expect("a protected set");
    let settings = EnforceSettings {
        agent_pid,
        lsm: LsmState::Off,
        priority_ring: false,
    };
    let enforcer = Enforcer::new(fake.enforce, None, protect, Arc::new(NoSignals), settings);
    let policy = EnforcementPolicy {
        id: 1,
        name: "no shells".to_owned(),
        enabled: true,
        event_types: vec!["execve".to_owned()],
        match_comm: "sh".to_owned(),
        action: "alert".to_owned(),
        ..EnforcementPolicy::default()
    };
    enforcer.replace_policies(vec![policy]).expect("a policy");
    enforcer.on_event(&mut execve().into());
    (enforcer, background)
}

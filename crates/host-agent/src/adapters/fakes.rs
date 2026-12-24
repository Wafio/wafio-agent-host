//! Parts over maps in memory.

use std::process;

use wafio_host_bpf::{
    FirewallMaps, HostMemory, MapScale, MapSizes, MemorySource, TraceAttachReport, XdpMode,
    fake::{firewall_maps, trace_maps},
};
use wafio_host_enforce::{EnforceSettings, Enforcer, LsmState, PidfdSignals};
use wafio_host_enrich::{Containers, SocketList};
use wafio_host_firewall::{Firewall, Settings};
use wafio_host_protect::{Background, ProtectSettings, ProtectedSet};
use wafio_host_trace::{TraceRuntime, TraceSettings};

use super::Tracing;

pub(crate) fn sizes() -> MapSizes {
    let memory = HostMemory {
        bytes: 16 << 30,
        source: MemorySource::Meminfo,
    };
    MapSizes::resolve(MapScale::Auto, memory, 4).unwrap()
}

pub(crate) fn firewall_over(maps: FirewallMaps) -> Firewall {
    let settings = Settings {
        interface: "eth0".into(),
        xdp_mode: XdpMode::Auto,
        pin_dir: "/sys/fs/bpf/wafio".into(),
        sizes: sizes(),
        control_plane_port: 0,
    };
    Firewall::from_maps(maps, settings, None)
}

pub(crate) fn firewall() -> Firewall {
    firewall_over(firewall_maps())
}

/// Needs a runtime. The background ends with the test.
pub(crate) fn tracing() -> (Tracing, Background) {
    let agent_pid = process::id();
    let maps = trace_maps();
    let (protect, background) =
        ProtectedSet::start(ProtectSettings::default(), maps.protect, agent_pid).unwrap();
    let settings = EnforceSettings {
        agent_pid,
        lsm: LsmState::Off,
        priority_ring: false,
    };
    let signals = std::sync::Arc::new(PidfdSignals::detect());
    let enforcer = Enforcer::new(maps.enforce, None, protect.clone(), signals, settings);
    let settings = TraceSettings {
        agent_pid,
        load: Default::default(),
        attach: TraceAttachReport::default(),
        demand: None,
        sizes: sizes(),
    };
    let containers = Containers::start(SocketList::default()).0;
    let runtime = TraceRuntime::without_rings(
        maps.runtime,
        enforcer.clone(),
        protect,
        containers,
        settings,
    );
    (Tracing { runtime, enforcer }, background)
}

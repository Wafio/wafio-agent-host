//! Shared fixtures of the tests.

use std::{
    io,
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use wafio_host_bpf::{
    BoxMap, FirewallHook, FirewallMaps, FirewallProgram, HostMemory, Map, MapError, MapScale,
    MapSizes, MemorySource, ScaleSource, XdpMode, fake::firewall_maps,
};
use wafio_host_model::{Timestamp, firewall::FeatureSet};

use crate::{
    Firewall, Settings,
    clock::Now,
    dataplane::{Dataplane, Host},
    handle::lock,
    status_report::Attached,
};

/// 2026-01-01T00:00:00Z, with the monotonic clock far from 0.
pub(crate) fn now() -> Now {
    Now {
        wall: "2026-01-01T00:00:00Z".parse().unwrap(),
        ktime: 1_000_000_000_000,
    }
}

pub(crate) fn every_feature() -> FeatureSet {
    FeatureSet {
        lockout_exemptions: true,
        geo_allow: true,
        allowlist_ports: true,
        egress_ipv6: true,
        other_protocols: true,
        control_plane_egress: true,
    }
}

/// A host whose SSH is on port 22 and whose programs are attached.
pub(crate) fn host() -> Host<'static> {
    Host {
        features: every_feature(),
        egress_hook: true,
        interface: "",
        control_plane_port: 0,
        ssh_ports: vec![22],
    }
}

pub(crate) fn dataplane() -> Dataplane {
    Dataplane::new(firewall_maps())
}

/// Of a firewall over maps without a kernel.
pub(crate) fn settings() -> Settings {
    Settings {
        interface: String::new(),
        xdp_mode: XdpMode::Auto,
        pin_dir: PathBuf::from("/sys/fs/bpf/wafio"),
        sizes: MapSizes {
            scale: 1.0,
            source: ScaleSource::Auto,
            memory: HostMemory {
                bytes: 0,
                source: MemorySource::Unknown,
            },
            possible_cpus: 1,
            maps: Vec::new(),
            warning: None,
        },
        control_plane_port: 0,
    }
}

/// As if the programs were on the interface of the index.
pub(crate) fn attach(firewall: &Firewall, index: u32) {
    let attached = Attached {
        interface_index: index,
        started_at: Timestamp::ZERO,
        xdp_mode: XdpMode::Driver,
        xdp_lost: false,
        unfiltered: Vec::new(),
    };
    lock(&firewall.inner.up).as_mut().unwrap().attached = Some(attached);
}

/// The loaded programs and their maps; `None` outside the lab VM, which names the objects in `WAFIO_TEST_BPF_DIR`.
pub(crate) fn lab_programs(pins: &Path) -> Option<(FirewallProgram, FirewallMaps)> {
    let objects = PathBuf::from(std::env::var_os("WAFIO_TEST_BPF_DIR")?);
    let memory = HostMemory {
        bytes: 1 << 30,
        source: MemorySource::Meminfo,
    };
    let sizes = MapSizes::resolve(MapScale::Share(0.05), memory, 2).unwrap();
    let (xdp, tc) = (objects.join("wafio_xdp.o"), objects.join("wafio_tc.o"));
    let mut program = FirewallProgram::load(&xdp, &tc, &sizes, pins).unwrap();
    let maps = program.take_maps().unwrap();
    Some((program, maps))
}

/// Whether the program of the direction lets a TCP packet with these flags pass, or a UDP packet of the same bytes.
pub(crate) fn passes(
    program: &FirewallProgram,
    outbound: bool,
    (src, src_port): (IpAddr, u16),
    (dst, dst_port): (IpAddr, u16),
    (proto, tcp_flags): (u8, u8),
) -> bool {
    let mut frame = vec![2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2];
    match (src, dst) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            frame.extend([0x08, 0x00, 0x45, 0, 0, 40, 0, 0, 0x40, 0, 64, proto, 0, 0]);
            frame.extend(src.octets().into_iter().chain(dst.octets()));
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            frame.extend([0x86, 0xdd, 0x60, 0, 0, 0, 0, 20, proto, 64]);
            frame.extend(src.octets().into_iter().chain(dst.octets()));
        }
        _ => panic!("{src} to {dst}"),
    }
    frame.extend(src_port.to_be_bytes());
    frame.extend(dst_port.to_be_bytes());
    // Sequence, acknowledgement, header length, flags, window, checksum and urgent pointer.
    frame.extend([
        0, 0, 0, 1, 0, 0, 0, 0, 0x50, tcp_flags, 0xff, 0xff, 0, 0, 0, 0,
    ]);
    // XDP_PASS and TC_ACT_OK.
    let (hook, passing) = if outbound {
        (FirewallHook::TcEgress, 0)
    } else {
        (FirewallHook::Xdp, 2)
    };
    program.test_run(hook, &frame).unwrap() == passing
}

#[derive(Default)]
struct Watch {
    /// Writes to go before one fails.
    fuse: Option<usize>,
    /// Reads of one key to go before one fails.
    read_fuse: Option<usize>,
    /// Every write of this name fails.
    refused: Option<&'static str>,
    log: Vec<String>,
}

/// Sees every write to the maps it wraps, in one order, and can fail one of them.
#[derive(Clone, Default)]
pub(crate) struct Watcher(Arc<Mutex<Watch>>);

impl Watcher {
    /// The write after `writes` more fails; the ones after it succeed again.
    pub fn fail_after(&self, writes: usize) {
        self.0.lock().unwrap().fuse = Some(writes);
    }

    /// The read after `reads` more fails; the ones after it succeed again.
    pub fn fail_read_after(&self, reads: usize) {
        self.0.lock().unwrap().read_fuse = Some(reads);
    }

    fn read(&self) -> Result<(), MapError> {
        let mut watch = self.0.lock().unwrap();
        if watch.read_fuse == Some(0) {
            watch.read_fuse = None;
            return Err(io::Error::other("read failed by the test").into());
        }
        watch.read_fuse = watch.read_fuse.map(|left| left - 1);
        Ok(())
    }

    /// Every write named like `insert allow4` fails from now on.
    pub fn refuse(&self, write: &'static str) {
        self.0.lock().unwrap().refused = Some(write);
    }

    pub fn disarm(&self) {
        self.0.lock().unwrap().fuse = None;
    }

    /// `insert <map>` and `remove <map>`, failed writes left out.
    pub fn log(&self) -> Vec<String> {
        self.0.lock().unwrap().log.clone()
    }

    fn write(&self, what: &str, map: &str) -> Result<(), MapError> {
        let mut watch = self.0.lock().unwrap();
        let write = format!("{what} {map}");
        if watch.fuse == Some(0) || watch.refused == Some(write.as_str()) {
            watch.fuse = None;
            return Err(io::Error::other("write failed by the test").into());
        }
        watch.fuse = watch.fuse.map(|left| left - 1);
        watch.log.push(write);
        Ok(())
    }

    pub fn wrap<K: 'static, V: 'static>(
        &self,
        name: &'static str,
        map: BoxMap<K, V>,
    ) -> BoxMap<K, V> {
        Box::new(Watched {
            inner: map,
            name,
            watcher: self.clone(),
        })
    }

    /// Wraps every map a desired state writes.
    pub fn watch(&self, maps: &mut FirewallMaps) {
        macro_rules! watch {
            ($($field:ident),*) => {$(
                let inner = std::mem::replace(&mut maps.$field, wafio_host_bpf::fake::FakeMap::new(0).boxed());
                maps.$field = self.wrap(stringify!($field), inner);
            )*};
        }
        macro_rules! watch_optional {
            ($($field:ident),*) => {$(
                maps.$field = maps.$field.take().map(|map| self.wrap(stringify!($field), map));
            )*};
        }
        watch!(
            config,
            rate_config,
            anomaly_config,
            port_scan_config,
            geo_blocked,
            geo_cidr4
        );
        watch!(geo_cidr6, port_policy, port_policy_config, egress_blocklist);
        watch_optional!(
            allow4, allow6, block4, block6, geo_config, geo_local4, geo_local6
        );
        watch_optional!(egress_subnet4, egress_subnet6);
    }
}

struct Watched<K, V> {
    inner: BoxMap<K, V>,
    name: &'static str,
    watcher: Watcher,
}

impl<K, V> Map<K, V> for Watched<K, V> {
    fn get(&self, key: &K) -> Result<Option<V>, MapError> {
        self.watcher.read()?;
        self.inner.get(key)
    }

    fn insert(&mut self, key: &K, value: &V) -> Result<(), MapError> {
        self.watcher.write("insert", self.name)?;
        self.inner.insert(key, value)
    }

    fn insert_new(&mut self, key: &K, value: &V) -> Result<bool, MapError> {
        self.watcher.write("insert", self.name)?;
        self.inner.insert_new(key, value)
    }

    fn remove(&mut self, key: &K) -> Result<bool, MapError> {
        self.watcher.write("remove", self.name)?;
        self.inner.remove(key)
    }

    fn for_each(&self, visit: &mut dyn FnMut(&K, &V)) -> Result<(), MapError> {
        self.inner.for_each(visit)
    }

    fn capacity(&self) -> u32 {
        self.inner.capacity()
    }
}

fn entries<K: std::fmt::Debug, V: std::fmt::Debug>(map: &dyn Map<K, V>) -> Vec<String> {
    let mut found = Vec::new();
    map.for_each(&mut |key, value| found.push(format!("{key:?}={value:?}")))
        .unwrap();
    found.sort();
    found
}

/// The policy maps without the country ones, as text: equal when the maps hold the same.
pub(crate) fn policy_dump(maps: &FirewallMaps) -> Vec<String> {
    let mut dump = Vec::new();
    macro_rules! dump {
        ($($field:ident),*) => {$(
            dump.push(format!("{}: {:?}", stringify!($field), entries(maps.$field.as_ref())));
        )*};
    }
    macro_rules! dump_optional {
        ($($field:ident),*) => {$(
            let held = maps.$field.as_deref().map(entries);
            dump.push(format!("{}: {held:?}", stringify!($field)));
        )*};
    }
    dump!(
        config,
        rate_config,
        anomaly_config,
        port_scan_config,
        port_policy,
        port_policy_config
    );
    dump!(egress_blocklist);
    dump_optional!(
        allow4,
        allow6,
        block4,
        block6,
        egress_subnet4,
        egress_subnet6
    );
    dump
}

/// The country maps, as text.
pub(crate) fn geo_dump(maps: &FirewallMaps) -> Vec<String> {
    let record = maps.geo_config.as_deref().map(entries);
    vec![
        format!("geo_blocked: {:?}", entries(maps.geo_blocked.as_ref())),
        format!("geo_cidr4: {:?}", entries(maps.geo_cidr4.as_ref())),
        format!("geo_cidr6: {:?}", entries(maps.geo_cidr6.as_ref())),
        format!("geo_config: {record:?}"),
    ]
}

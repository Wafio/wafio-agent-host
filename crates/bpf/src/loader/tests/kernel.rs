//! The loader in a running kernel: needs root, the BPF filesystem and the built objects.

use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr},
    os::unix::fs::MetadataExt,
};

use aya::Ebpf;
use rustix::process::{Resource, Rlimit, setrlimit};

use super::{super::firewall::SHARED, *};
use crate::{
    FirewallMaps, KprobeTwins, LsmMaps, TraceMaps,
    abi::{IpKey, IpListVal, Prefix4Key},
    map::map_data,
    probes::{TRACE_PROBES, kernel_functions},
    trace_program::attach::attach_probe,
};

/// The built objects and a pin directory, or `None` where nothing can be loaded.
struct Lab {
    objects: PathBuf,
    pins: PathBuf,
}

impl Lab {
    fn new(test: &str) -> Option<Self> {
        let objects = built_objects()?;
        if fs::metadata("/proc/self").map_or(true, |me| me.uid() != 0) {
            eprintln!("skipped: loading BPF needs root");
            return None;
        }
        // Kernels before 5.11 charge maps to this limit; the agent raises it at start.
        let unlimited = Rlimit {
            current: None,
            maximum: None,
        };
        setrlimit(Resource::Memlock, unlimited).unwrap();
        let pins = format!("/sys/fs/bpf/wafio-test-{}-{test}", std::process::id());
        Some(Self {
            objects,
            pins: pins.into(),
        })
    }

    fn object(&self, name: &str) -> PathBuf {
        self.objects.join(name)
    }

    fn pinned(&self) -> usize {
        fs::read_dir(&self.pins).map_or(0, Iterator::count)
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = fs::remove_dir(&self.pins);
    }
}

fn small_sizes() -> MapSizes {
    let memory = HostMemory {
        bytes: 1 << 30,
        source: MemorySource::Meminfo,
    };
    MapSizes::resolve(MapScale::Share(0.05), memory, 2).unwrap()
}

fn id(object: &Ebpf, name: &str) -> u32 {
    let map = map_data(object.map(name).unwrap()).unwrap();
    map.info().unwrap().id()
}

fn key(host: u32) -> IpKey {
    IpKey::from(IpAddr::V4(Ipv4Addr::from(host)))
}

#[test]
fn the_firewall_objects_load_at_their_sizes_and_share_their_maps() {
    let Some(lab) = Lab::new("firewall") else {
        return;
    };
    let sizes = small_sizes();
    let (xdp, tc) = (lab.object("wafio_xdp.o"), lab.object("wafio_tc.o"));
    let FirewallObjects {
        mut xdp,
        mut tc,
        tail_calls: _tail_calls,
        features,
        unfiltered,
        dropped: _,
        connections: _,
    } = load_firewall(&xdp, &tc, &sizes, &lab.pins).unwrap();
    assert_eq!(unfiltered, []);
    for name in SHARED {
        assert_eq!(id(&xdp, name), id(&tc, name), "{name}");
    }
    assert_eq!(lab.pinned(), 0, "the pins are only for the load");
    assert!(features.lockout_exemptions && features.geo_allow);
    assert!(features.allowlist_ports && features.egress_ipv6);

    let mut maps = FirewallMaps::take(&mut xdp, &mut tc).unwrap();
    assert_eq!(
        Some(maps.conntrack.capacity()),
        sizes.max_entries("wafio_conntrack")
    );
    assert_eq!(Some(maps.jail.capacity()), sizes.max_entries("wafio_jail"));

    // More than one batch, then every entry exactly once.
    for host in 0..10_000 {
        let value = IpListVal {
            added_ns: u64::from(host),
            ..IpListVal::default()
        };
        assert!(maps.jail.insert_new(&key(host), &value).unwrap());
    }
    assert!(
        !maps
            .jail
            .insert_new(&key(1), &IpListVal::default())
            .unwrap()
    );
    let mut seen = BTreeMap::new();
    maps.jail
        .for_each(&mut |key, value| {
            assert!(seen.insert(*key, value.added_ns).is_none());
        })
        .unwrap();
    assert_eq!(seen.len(), 10_000);
    assert_eq!(seen[&key(9_999)], 9_999);
    assert!(maps.jail.remove(&key(1)).unwrap());
    assert!(!maps.jail.remove(&key(1)).unwrap());

    let block4 = maps.block4.as_mut().unwrap();
    let prefix = |prefixlen| Prefix4Key {
        prefixlen,
        addr: [10, 0, 0, 0],
    };
    let refused = block4.insert_new(&prefix(16), &Default::default());
    assert!(refused.is_err(), "{refused:?}");
    // A shorter or longer prefix over the same address is another entry.
    block4.insert(&prefix(16), &Default::default()).unwrap();
    block4.insert(&prefix(24), &Default::default()).unwrap();
    let mut prefixes = Vec::new();
    block4
        .for_each(&mut |key, _| prefixes.push(key.prefixlen))
        .unwrap();
    prefixes.sort_unstable();
    assert_eq!(prefixes, [16, 24]);
    assert!(block4.remove(&prefix(16)).unwrap());
    assert!(!block4.remove(&prefix(16)).unwrap());

    let mut counted = 0;
    maps.metrics
        .for_each(&mut |_, values| counted = values.0.len())
        .unwrap();
    assert!(counted > 0, "one value for each possible CPU");
}

#[test]
fn a_pin_directory_off_the_bpf_filesystem_says_why() {
    let Some(mut lab) = Lab::new("off-bpffs") else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    lab.pins = dir.path().join("pins");
    let (xdp, tc) = (lab.object("wafio_xdp.o"), lab.object("wafio_tc.o"));
    let error = load_firewall(&xdp, &tc, &small_sizes(), &lab.pins)
        .err()
        .unwrap()
        .to_string();
    // The kernel refuses with EPERM, which the message has to keep.
    assert!(error.contains("(os error 1)"), "{error}");
    assert!(error.contains("must be on a BPF filesystem"), "{error}");
}

#[test]
fn the_firewall_objects_load_at_the_sizes_they_declare() {
    let Some(lab) = Lab::new("ceiling") else {
        return;
    };
    let (xdp, tc) = (lab.object("wafio_xdp.o"), lab.object("wafio_tc.o"));
    let loaded = load_firewall(&xdp, &tc, &full_sizes(), &lab.pins).unwrap();
    for name in SHARED {
        assert_eq!(id(&loaded.xdp, name), id(&loaded.tc, name), "{name}");
    }
}

#[test]
fn the_trace_and_lsm_objects_load_on_shared_maps() {
    let Some(lab) = Lab::new("trace") else {
        return;
    };
    let path = lab.object("wafio_trace.o");
    let mut trace = load_trace(&path, &small_sizes(), KprobeTwins::Auto).unwrap();
    eprintln!("kprobe twins: {:?}", trace.twins.keys());
    eprintln!("dropped: {:?}", trace.report.dropped);
    TraceMaps::take(&mut trace.object).unwrap();

    let lsm = load_lsm(&trace.shared, &lab.object("wafio_lsm.o"), &lab.pins);
    assert_eq!(lab.pinned(), 0);
    let btf_lsm = fs::read_to_string("/sys/kernel/security/lsm")
        .is_ok_and(|list| list.trim().split(',').any(|name| name == "bpf"));
    let (mut lsm, dropped) = match lsm {
        Ok(loaded) => loaded,
        Err(error) if !btf_lsm => return eprintln!("no BPF-LSM here: {error}"),
        Err(error) => panic!("{error}"),
    };
    eprintln!("LSM dropped: {dropped:?}");
    for (name, map) in &trace.shared {
        assert_eq!(id(&lsm, name), map.info().unwrap().id(), "{name}");
    }
    LsmMaps::take(&mut lsm, Vec::new(), dropped).unwrap();
}

/// Where the kernel refuses a probe on a function it has, the program that takes its place attaches.
#[test]
fn a_refused_kprobe_gives_way_to_its_replacement() {
    let Some(lab) = Lab::new("instead") else {
        return;
    };
    let object = lab.object("wafio_trace.o");
    let loaded = load_trace(&object, &small_sizes(), KprobeTwins::Off).unwrap();
    let mut object = loaded.object;
    for name in ["raw_sendmsg", "ia32_sys_call"] {
        let probe = TRACE_PROBES
            .iter()
            .find(|probe| probe.name == name)
            .unwrap();
        // Not a kprobe program, so the kprobe fails.
        let refused = probe.program_named("trace_raw_sendmsg");
        let found = kernel_functions(&[name.to_owned()]).unwrap();

        let attached = attach_probe(&mut object, &refused);

        match attached {
            Ok(link) => drop(link),
            Err(failure) => assert!(failure.absent && found.is_empty(), "{}", failure.reason),
        }
        println!("LAB-INFO {name} in the symbol table: {}", !found.is_empty());
    }
}

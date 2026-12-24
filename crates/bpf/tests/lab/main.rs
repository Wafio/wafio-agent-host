//! All four objects in a running kernel, through the crate's API: attach to `lo`, read events, detach, and leave what
//! other software put on the hooks. It changes the programs and qdiscs of the machine, so it runs in a throwaway VM:
//! `scripts/kernel-lab/run.sh`.

mod links;
mod tc;

use std::{
    collections::BTreeSet,
    env,
    fmt::Debug,
    fs::{self, Permissions},
    net::{IpAddr, Ipv4Addr, UdpSocket},
    os::{
        fd::AsFd,
        unix::fs::{PermissionsExt, chown, symlink},
    },
    path::{Path, PathBuf},
    process::Command,
    sync::mpsc::{self, Receiver},
    thread,
    time::{Duration, Instant},
};

use aya::programs::{SchedClassifier, links::LinkType, loaded_links, loaded_programs};
use rustix::process::{Resource, Rlimit, setrlimit};
use wafio_host_bpf::{
    AttachError, DemandProbes, FirewallAttachReport, FirewallHook, FirewallProgram, HostMemory,
    KprobeTwins, MapScale, MapSizes, MemorySource, PerfReader, ProbeNeeds, RingReader, Stop,
    TcAttachment, TcHooks, TraceMaps, TraceProgram, XdpMode,
    abi::{
        BlockVal, ConnKey, ConnVal, GlobalConfig, OPEN_FILE, PerfEventData, Prefix4Key,
        REASON_BLOCKLIST, TraceConfig, TraceOpenCtl, WafioEvent,
    },
};

const PATIENCE: Duration = Duration::from_secs(10);
const BLOCKED: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);
const OUR_INGRESS_HANDLE: u32 = 0x5741_4649;
const BOTH_HOOKS: TcHooks = TcHooks {
    ingress: true,
    egress: true,
};
/// `TRACE_EVENT_EXECVE` of `wafio_trace.h`.
const EXECVE: u32 = 1;
const XDP_DROP: u32 = 1;
const XDP_PASS: u32 = 2;

struct Lab {
    objects: PathBuf,
    pins: PathBuf,
    sizes: MapSizes,
    kernel: (u32, u32),
}

impl Lab {
    fn new() -> Self {
        let unlimited = Rlimit {
            current: None,
            maximum: None,
        };
        setrlimit(Resource::Memlock, unlimited).unwrap();
        let memory = HostMemory {
            bytes: 1 << 30,
            source: MemorySource::Meminfo,
        };
        let release = fs::read_to_string("/proc/sys/kernel/osrelease").unwrap();
        let mut version = release.split(|c: char| !c.is_ascii_digit());
        let mut number = || version.next().unwrap().parse::<u32>().unwrap();
        Self {
            objects: env::var_os("WAFIO_TEST_BPF_DIR")
                .expect("WAFIO_TEST_BPF_DIR names the built objects")
                .into(),
            pins: "/sys/fs/bpf/wafio-lab".into(),
            sizes: MapSizes::resolve(MapScale::Share(0.05), memory, 2).unwrap(),
            kernel: (number(), number()),
        }
    }

    /// Linux 6.6 and later attach TC programs through TCX.
    fn tcx(&self) -> bool {
        self.kernel >= (6, 6)
    }

    fn object(&self, name: &str) -> PathBuf {
        self.objects.join(name)
    }

    fn firewall(&self) -> FirewallProgram {
        let (xdp, tc) = (self.object("wafio_xdp.o"), self.object("wafio_tc.o"));
        FirewallProgram::load(&xdp, &tc, &self.sizes, &self.pins).unwrap()
    }

    fn attach(&self, firewall: &mut FirewallProgram) -> FirewallAttachReport {
        let report = firewall.attach("lo", XdpMode::Auto).unwrap();
        println!("LAB-INFO {report:?}");
        assert_eq!(report.interface_index, 1);
        assert_eq!(report.xdp_unfiltered, []);
        let how = if self.tcx() {
            TcAttachment::Tcx
        } else {
            TcAttachment::Clsact
        };
        assert_eq!((report.tc_ingress, report.tc_egress), (how, how));
        assert_eq!(firewall.tc_hooks().unwrap(), BOTH_HOOKS);
        report
    }
}

/// Waits for what the kernel does after the last handle closes.
fn eventually<T: Debug>(what: &str, left: impl Fn() -> Vec<T>) {
    let deadline = Instant::now() + PATIENCE;
    loop {
        let rest = left();
        if rest.is_empty() {
            return;
        }
        assert!(Instant::now() < deadline, "{what}: {rest:?}");
        thread::sleep(Duration::from_millis(20));
    }
}

fn our_programs(but: &BTreeSet<u32>) -> Vec<String> {
    loaded_programs()
        .filter_map(Result::ok)
        .filter(|program| !but.contains(&program.id()))
        .filter_map(|program| program.name_as_str().map(str::to_owned))
        .filter(|name| name.starts_with("wafio_") || name.starts_with("trace_"))
        .collect()
}

/// Links, filters and programs hold a program, so none left means all of them are gone.
fn nothing_left(but: &BTreeSet<u32>) {
    eventually("programs of the agent are still loaded", || {
        our_programs(but)
    });
}

fn xdp_links() -> Vec<u32> {
    loaded_links()
        .filter_map(Result::ok)
        .filter(|link| matches!(link.link_type(), Ok(LinkType::Xdp)))
        .map(|link| link.id())
        .collect()
}

/// An Ethernet frame with a UDP datagram from port 4000 to port 9, without checksums.
fn datagram(source: Ipv4Addr, destination: Ipv4Addr) -> Vec<u8> {
    let mut packet = vec![0; 12];
    packet.extend([0x08, 0x00]);
    packet.extend([0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0]);
    packet.extend(source.octets());
    packet.extend(destination.octets());
    packet.extend([0x0f, 0xa0, 0, 9, 0, 8, 0, 0]);
    packet
}

/// Sends one datagram from the blocked address until the firewall reports the drop.
fn read_a_drop(reader: PerfReader) {
    let (records, received) = mpsc::channel();
    let stop = Stop::new().unwrap();
    let reading = thread::spawn({
        let stop = stop.clone();
        move || {
            reader.run(
                &stop,
                &|| Duration::from_millis(2),
                &mut |record| records.send(record.to_vec()).unwrap(),
                &mut |lost| println!("LAB-INFO perf lost {lost}"),
            )
        }
    });
    let sender = UdpSocket::bind((BLOCKED, 0)).unwrap();
    sender.send_to(b"wafio", "127.0.0.1:9").unwrap();

    let event = wait_for(&received, |record| {
        let event = PerfEventData::from_record(record)?;
        (event.src_ip.address() == Some(IpAddr::V4(BLOCKED))).then_some(event)
    });
    assert_eq!(event.reason, REASON_BLOCKLIST);
    stop.stop();
    reading.join().unwrap().unwrap();
}

fn wait_for<T>(records: &Receiver<Vec<u8>>, wanted: impl Fn(&[u8]) -> Option<T>) -> T {
    let deadline = Instant::now() + PATIENCE;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let record = records.recv_timeout(left).expect("the event never came");
        if let Some(found) = wanted(&record) {
            return found;
        }
    }
}

fn firewall_reports_a_drop_and_leaves_nothing(lab: &Lab, lo: &mut tc::Lo) {
    let mut firewall = lab.firewall();
    lab.attach(&mut firewall);
    assert!(firewall.attach("lo", XdpMode::Auto).is_err(), "twice");

    let mut maps = firewall.take_maps().unwrap();
    let config = GlobalConfig {
        enabled: 1,
        log_blocked: 1,
        ..GlobalConfig::default()
    };
    maps.config.insert(&0, &config).unwrap();
    let blocked = Prefix4Key {
        prefixlen: 32,
        addr: BLOCKED.octets(),
    };
    let block4 = maps.block4.as_mut().unwrap();
    block4.insert(&blocked, &BlockVal::default()).unwrap();
    let verdict = |hook, source| {
        let packet = datagram(source, Ipv4Addr::LOCALHOST);
        firewall.test_run(hook, &packet).unwrap()
    };
    assert_eq!(verdict(FirewallHook::Xdp, BLOCKED), XDP_DROP);
    let other = Ipv4Addr::new(127, 0, 0, 3);
    assert_eq!(verdict(FirewallHook::Xdp, other), XDP_PASS);
    for hook in [FirewallHook::TcIngress, FirewallHook::TcEgress] {
        println!("LAB-INFO {hook} verdict {}", verdict(hook, other));
    }
    read_a_drop(firewall.take_events().unwrap());
    drop(maps);

    firewall.detach().unwrap();
    assert_eq!(lo.qdisc(), None, "the clsact the agent added");
    assert_eq!(left_under(&lab.pins), 0, "the pins");
    nothing_left(&BTreeSet::new());
}

/// The directory stays at stop, empty of the pins of a load.
fn left_under(dir: &Path) -> usize {
    fs::read_dir(dir).unwrap().count()
}

fn filters_of_other_software_survive(lab: &Lab, lo: &mut tc::Lo, other: &SchedClassifier) {
    let theirs = BTreeSet::from([other.info().unwrap().id()]);
    let program = other.fd().unwrap().as_fd();
    lo.add_qdisc("clsact");
    lo.add_filter(tc::INGRESS, "foreign_test", 0x1234, 2, program);
    // Our handle under another name and priority is still not ours.
    lo.add_filter(tc::EGRESS, "theirs", OUR_INGRESS_HANDLE, 4, program);

    let mut firewall = lab.firewall();
    lab.attach(&mut firewall);
    firewall.detach().unwrap();

    assert_eq!(lo.qdisc().as_deref(), Some("clsact"));
    assert_eq!(
        lo.filters(tc::INGRESS),
        [("foreign_test".to_owned(), 0x1234, 2)]
    );
    assert_eq!(
        lo.filters(tc::EGRESS),
        [("theirs".to_owned(), OUR_INGRESS_HANDLE, 4)]
    );
    lo.remove_qdisc("clsact");
    nothing_left(&theirs);
}

/// A filter added while the agent runs keeps the qdisc the agent added.
fn a_later_filter_survives_the_detach(lab: &Lab, lo: &mut tc::Lo, other: &SchedClassifier) {
    let theirs = BTreeSet::from([other.info().unwrap().id()]);
    let program = other.fd().unwrap().as_fd();
    let mut firewall = lab.firewall();
    lab.attach(&mut firewall);
    if lab.tcx() {
        lo.add_qdisc("clsact");
    }
    lo.add_filter(tc::EGRESS, "foreign_test", 0x1234, 2, program);
    firewall.detach().unwrap();

    assert_eq!(lo.qdisc().as_deref(), Some("clsact"));
    assert_eq!(lo.filters(tc::INGRESS), []);
    assert_eq!(
        lo.filters(tc::EGRESS),
        [("foreign_test".to_owned(), 0x1234, 2)]
    );
    lo.remove_qdisc("clsact");
    nothing_left(&theirs);
}

/// Anyone may remove a legacy filter; a TCX link is the agent's alone.
fn a_removed_filter_is_seen(lab: &Lab, lo: &mut tc::Lo) {
    let mut firewall = lab.firewall();
    assert_eq!(firewall.tc_hooks().unwrap(), TcHooks::default());
    lab.attach(&mut firewall);
    if !lab.tcx() {
        lo.remove_qdisc("clsact");
        assert_eq!(firewall.tc_hooks().unwrap(), TcHooks::default());
        // The detach removes the qdisc the agent added, so it needs one to remove.
        lo.add_qdisc("clsact");
    }
    firewall.detach().unwrap();
    assert_eq!(lo.qdisc(), None);
    nothing_left(&BTreeSet::new());
}

fn a_detached_hook_is_seen_and_put_back(lab: &Lab, lo: &mut tc::Lo) {
    let (xdp, tc) = (lab.object("wafio_xdp.o"), lab.object("wafio_tc.o"));
    FirewallProgram::preflight(&xdp, &tc, "lo", &lab.pins).unwrap();
    let missing = FirewallProgram::preflight(&xdp, &tc, "none0", &lab.pins).unwrap_err();
    assert_eq!(missing.to_string(), "interface \"none0\": Link not found");

    let mut firewall = lab.firewall();
    lab.attach(&mut firewall);
    assert_eq!(firewall.lost_hooks().unwrap(), []);
    let held = FirewallProgram::preflight(&xdp, &tc, "lo", &lab.pins).unwrap_err();
    assert!(
        held.to_string()
            .starts_with("XDP on lo is held by program "),
        "{held}"
    );

    assert_eq!(links::detach(LinkType::Xdp), 1);
    if lab.tcx() {
        assert_eq!(links::detach(LinkType::Tcx), 2);
    } else {
        lo.remove_qdisc("clsact");
    }
    let all = [
        FirewallHook::Xdp,
        FirewallHook::TcIngress,
        FirewallHook::TcEgress,
    ];
    assert_eq!(firewall.lost_hooks().unwrap(), all);
    assert_eq!(firewall.tc_hooks().unwrap(), TcHooks::default());

    let repaired = firewall.repair(&[FirewallHook::TcEgress]).unwrap();
    assert!(repaired.failures.is_empty(), "{:?}", repaired.failures);
    assert_eq!(repaired.restored, all[..2]);
    assert_eq!(firewall.lost_hooks().unwrap(), all[2..]);
    let repaired = firewall.repair(&[]).unwrap();
    assert!(repaired.failures.is_empty(), "{:?}", repaired.failures);
    assert_eq!(repaired.restored, all[2..]);
    assert_eq!(firewall.tc_hooks().unwrap(), BOTH_HOOKS);
    assert_eq!(firewall.rearm_xdp(), []);

    firewall.detach().unwrap();
    assert_eq!(lo.qdisc(), None);
    nothing_left(&BTreeSet::new());
}

/// An interface that went away takes its hooks with it: nothing can be put back.
fn an_interface_made_again_is_told_apart(lab: &Lab, lo: &mut tc::Lo) {
    lo.add_veth("wfa", "wfb");
    let mut firewall = lab.firewall();
    let report = firewall.attach("wfa", XdpMode::Auto).unwrap();
    println!("LAB-INFO on a veth: {report:?}");
    assert_eq!(firewall.lost_hooks().unwrap(), []);

    lo.remove_link("wfa");
    lo.add_veth("wfa", "wfb");

    let error = firewall.lost_hooks().unwrap_err();
    assert!(
        matches!(error, AttachError::InterfaceReplaced(None)),
        "{error}"
    );
    assert!(!error.is_lasting());
    assert!(firewall.repair(&[]).is_err());
    // Legacy filters went with the interface, and their removal says so.
    println!(
        "LAB-INFO detach from a gone interface: {:?}",
        firewall.detach()
    );
    lo.remove_link("wfa");
    nothing_left(&BTreeSet::new());
}

/// The next run reads what this one leaves pinned, and only when nobody else could have written it.
fn the_connections_stay_for_the_next_run(lab: &Lab) {
    let pin = lab.pins.join("wafio_conntrack");
    let mut first = lab.firewall();
    let mut maps = first.take_maps().unwrap();
    let key = ConnKey {
        proto: 6,
        ..ConnKey::default()
    };
    maps.conntrack.insert(&key, &ConnVal::default()).unwrap();
    first.pin_connections().unwrap();
    first.pin_connections().unwrap();
    first.detach().unwrap();
    drop(maps);

    // A load leaves the pin of the last run alone.
    let second = lab.firewall();
    assert_eq!(left_under(&lab.pins), 1);
    let mut earlier = second.take_earlier_connections().unwrap().unwrap();
    assert!(earlier.get(&key).unwrap().is_some());
    let written = earlier.insert(&key, &ConnVal::default());
    assert!(written.is_err(), "opened read only");
    assert!(earlier.remove(&key).is_err(), "opened read only");

    let refused = |why: &str| {
        let error = second.take_earlier_connections().err().unwrap();
        assert!(error.to_string().ends_with(why), "{error}");
    };
    let not_private = "is not private to the agent";
    chown(&pin, Some(65534), None).unwrap();
    refused(not_private);
    chown(&pin, Some(0), None).unwrap();
    let mode = |mode| fs::set_permissions(&lab.pins, Permissions::from_mode(mode)).unwrap();
    mode(0o770);
    refused(not_private);
    mode(0o700);
    let moved = lab.pins.join("moved");
    fs::rename(&pin, &moved).unwrap();
    symlink(&moved, &pin).unwrap();
    refused(not_private);
    fs::remove_file(&pin).unwrap();
    assert!(second.take_earlier_connections().unwrap().is_none());

    let mut object = aya::Ebpf::load_file(lab.object("wafio_xdp.o")).unwrap();
    let other = object.map_mut("wafio_rate_state").unwrap();
    other.pin(&pin).unwrap();
    refused("holds other entries");

    fs::remove_file(&pin).unwrap();
    fs::remove_file(&moved).unwrap();
    drop(object);
    drop(earlier);
    second.detach().unwrap();
    nothing_left(&BTreeSet::new());
}

/// Legacy filters outlive a killed agent.
fn filters_of_a_killed_agent_give_way(lab: &Lab, lo: &mut tc::Lo, other: &SchedClassifier) {
    let theirs = BTreeSet::from([other.info().unwrap().id()]);
    let program = other.fd().unwrap().as_fd();
    lo.add_qdisc("clsact");
    lo.add_filter(tc::INGRESS, "wafio_ingress", OUR_INGRESS_HANDLE, 1, program);

    let mut firewall = lab.firewall();
    lab.attach(&mut firewall);
    assert_eq!(
        lo.filters(tc::INGRESS),
        [("wafio_ingress".to_owned(), OUR_INGRESS_HANDLE, 1)]
    );
    assert_eq!(lo.filters(tc::EGRESS).len(), 1);
    firewall.detach().unwrap();

    assert_eq!(lo.filters(tc::INGRESS), []);
    assert_eq!(lo.qdisc().as_deref(), Some("clsact"), "it was there before");
    lo.remove_qdisc("clsact");
    nothing_left(&theirs);
}

fn an_ingress_qdisc_stops_the_attach(lab: &Lab, lo: &mut tc::Lo, other: &SchedClassifier) {
    let theirs = BTreeSet::from([other.info().unwrap().id()]);
    lo.add_qdisc("ingress");
    let mut firewall = lab.firewall();

    let error = firewall.attach("lo", XdpMode::Auto).unwrap_err();

    println!("LAB-INFO {error}");
    assert!(error.to_string().contains("prevents clsact"), "{error}");
    eventually("XDP stayed attached", xdp_links);
    firewall.detach().unwrap();
    assert_eq!(lo.qdisc().as_deref(), Some("ingress"));
    lo.remove_qdisc("ingress");
    nothing_left(&theirs);
}

fn read_an_exec(ring: RingReader) {
    let (records, received) = mpsc::channel();
    let stop = Stop::new().unwrap();
    let reading = thread::spawn({
        let stop = stop.clone();
        move || {
            ring.run(&stop, &|| Duration::ZERO, &mut |record| {
                records.send(record.to_vec()).unwrap();
            })
        }
    });
    let mut child = Command::new("/bin/true").spawn().unwrap();
    let pid = child.id();
    assert!(child.wait().unwrap().success());

    let program = wait_for(&received, |record| {
        let event = WafioEvent::from_record(record)?;
        let file = event.filename.split(|byte| *byte == 0).next()?;
        (event.pid == pid && event.event_type == EXECVE && !file.is_empty()).then(|| file.to_vec())
    });
    println!(
        "LAB-INFO ring event of pid {pid}: {}",
        String::from_utf8_lossy(&program)
    );
    stop.stop();
    reading.join().unwrap().unwrap();
}

fn trace_and_lsm_report_an_exec_and_leave_nothing(lab: &Lab) {
    let object = lab.object("wafio_trace.o");
    let (mut trace, load) =
        TraceProgram::load(&object, &lab.sizes, KprobeTwins::Auto, &lab.pins).unwrap();
    println!("LAB-INFO dropped at load: {:?}", load.dropped);
    let mut maps = trace.take_maps().unwrap();
    let config = TraceConfig {
        enabled: 1,
        event_mask_lo: 1 << (EXECVE - 1),
        ..TraceConfig::default()
    };
    maps.runtime.config.insert(&0, &config).unwrap();
    let (ring, priority) = trace.take_rings().unwrap();
    assert!(priority.is_some(), "the priority ring");

    let demand = trace.demand_probes();
    let (links, report) = trace.attach().unwrap();
    println!(
        "LAB-INFO attached {}/{}, kprobes {:?}, missing {:?}",
        report.attached.len(),
        report.expected,
        report.kprobes,
        report.missing
    );
    assert!(report.open_results && report.protection_inherited);
    let lsm = trace.load_lsm(&lab.object("wafio_lsm.o")).unwrap();
    assert_eq!(left_under(&lab.pins), 0, "the pins after the LSM load");
    println!(
        "LAB-INFO LSM hooks {:?}, dropped {:?}",
        lsm.hooks,
        lsm.dropped.iter().map(|d| &d.name).collect::<Vec<_>>()
    );
    assert!(!lsm.hooks.is_empty());
    for dropped in &lsm.dropped {
        // `bpf_d_path` needs 5.11, and a struct argument of `path_chown` 6.1.
        let may_drop = match dropped.name.as_str() {
            "wafio_lsm_exec" | "wafio_lsm_open" => lab.kernel < (5, 11),
            "wafio_lsm_chown" => lab.kernel < (6, 1),
            _ => false,
        };
        assert!(may_drop, "{}: {}", dropped.name, dropped.reason);
    }

    read_an_exec(ring);
    demand_probes_follow_the_wish(lab, &trace, &mut maps);
    println!("LAB-INFO skipped runs: {}", TraceProgram::skipped_runs());

    drop(lsm);
    drop(links);
    drop(priority);
    demand.follow(EVERY_PROBE);
    trace.detach().unwrap();
    assert!(demand.report().attached.is_empty(), "after the stop");
    demand.follow(EVERY_PROBE);
    assert!(demand.report().attached.is_empty(), "a wish after the stop");
    drop(maps);
    nothing_left(&BTreeSet::new());
}

const EVERY_PROBE: ProbeNeeds = ProbeNeeds {
    accepts: true,
    open_files: true,
    unlinks: true,
    renames: true,
    refused_sends: true,
};

fn demand_probes_follow_the_wish(lab: &Lab, trace: &TraceProgram, maps: &mut TraceMaps) {
    let demand = trace.demand_probes();
    let switch = maps.runtime.open_ctl.as_mut().unwrap();
    demand.follow(EVERY_PROBE);
    let report = demand.report();
    assert_eq!(report.missing["security_file_open"], "open results are off");
    let armed = TraceOpenCtl { defer: 1, late: 0 };
    switch.insert(&0, &armed).unwrap();
    let waits_for_file = || switch.get(&0).unwrap().unwrap().defer & OPEN_FILE != 0;
    // Exit probes cannot come back before 5.13, so they stay.
    let stay: &[&str] = if lab.kernel < (5, 13) {
        &["security_path_mknod", "security_socket_sendmsg"]
    } else {
        &[]
    };
    for _ in 0..2 {
        demand.follow(EVERY_PROBE);
        let report = demand.report();
        println!("LAB-INFO on demand {report:?}");
        assert!(report.missing.is_empty());
        for probe in [
            "inet_csk_accept",
            "security_file_open",
            "security_path_mknod",
            "security_path_unlink",
            "security_path_symlink",
            "security_socket_sendmsg",
        ] {
            assert!(report.attached.iter().any(|name| name == probe), "{probe}");
        }
        assert!(waits_for_file());

        demand.follow(ProbeNeeds::default());
        let report = demand.report();
        assert_eq!(report.attached, stay, "{:?}", report.missing);
        assert!(!waits_for_file());
    }
}

#[test]
#[ignore = "changes the programs and qdiscs of the machine: scripts/kernel-lab/run.sh runs it in a throwaway VM"]
fn the_four_objects_attach_report_events_and_detach() {
    let lab = Lab::new();
    let mut lo = tc::Lo::open();
    nothing_left(&BTreeSet::new());

    firewall_reports_a_drop_and_leaves_nothing(&lab, &mut lo);
    a_removed_filter_is_seen(&lab, &mut lo);
    a_detached_hook_is_seen_and_put_back(&lab, &mut lo);
    an_interface_made_again_is_told_apart(&lab, &mut lo);
    the_connections_stay_for_the_next_run(&lab);
    beside_other_software(&lab, &mut lo);
    trace_and_lsm_report_an_exec_and_leave_nothing(&lab);
    println!("LAB-INFO all scenarios passed");
}

/// The other software's filters run a TC program of its own.
fn beside_other_software(lab: &Lab, lo: &mut tc::Lo) {
    let mut object = aya::Ebpf::load_file(lab.object("wafio_tc.o")).unwrap();
    let other: &mut SchedClassifier = object
        .program_mut("wafio_tc_egress")
        .unwrap()
        .try_into()
        .unwrap();
    other.load().unwrap();
    filters_of_other_software_survive(lab, lo, other);
    a_later_filter_survives_the_detach(lab, lo, other);
    if !lab.tcx() {
        filters_of_a_killed_agent_give_way(lab, lo, other);
        an_ingress_qdisc_stops_the_attach(lab, lo, other);
    }
}

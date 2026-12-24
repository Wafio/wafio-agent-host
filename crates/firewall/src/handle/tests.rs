//! The handle over maps without a kernel.

use std::path::PathBuf;

use wafio_host_bpf::{
    HostMemory, Map, MapError, MapSizes, MemorySource, ScaleSource, XdpMode, fake::firewall_maps,
};
use wafio_host_model::firewall::IpEntry;

use super::*;
use crate::{background::report_end, ranges::tests::database, status_report::Attached};
use wafio_host_bpf::ReadError;
use wafio_host_model::Timestamp;

fn settings() -> Settings {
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

fn firewall() -> Firewall {
    Firewall::from_maps(firewall_maps(), settings(), None)
}

fn block(address: &str) -> ListChange {
    ListChange::AddBlocked(vec![IpEntry {
        ip: address.to_owned(),
        ..IpEntry::default()
    }])
}

fn blocked(firewall: &Firewall) -> Vec<String> {
    let entries = firewall.blocklist(0).unwrap();
    entries.into_iter().map(|entry| entry.ip).collect()
}

#[test]
fn a_reader_that_ended_shows_in_the_status() {
    let firewall = firewall();
    let before = firewall.status().coverage_warnings;
    report_end(Ok(()), &firewall.inner.events);
    assert_eq!(firewall.status().coverage_warnings, before);

    let failed = ReadError::Poll(std::io::Error::other("boom"));
    report_end(Err(failed), &firewall.inner.events);
    assert_eq!(
        firewall.status().coverage_warnings.last().unwrap(),
        "no firewall events until the agent is restarted: poll: boom"
    );
}

#[test]
fn the_last_reading_never_looks_at_the_maps() {
    let firewall = firewall();
    assert!(firewall.last_metrics().is_none());
    firewall.poll_counters();
    // With the dataplane held, as during a long apply.
    let _held = lock(&firewall.inner.up);
    assert_eq!(firewall.last_metrics().unwrap().rx_packets, 0);
}

#[test]
fn a_snapshot_taken_before_an_apply_puts_it_back() {
    let firewall = firewall();
    firewall.change_list(block("192.0.2.1")).unwrap();
    let snapshot = firewall.snapshot().unwrap();
    let state = DesiredState {
        blocklist: Some(Vec::new()),
        ..DesiredState::default()
    };
    firewall.apply(&state).unwrap();
    assert!(blocked(&firewall).is_empty());
    firewall.restore(snapshot).unwrap();
    assert_eq!(blocked(&firewall), ["192.0.2.1"]);
}

#[test]
fn a_foreign_snapshot_is_refused() {
    let refused = firewall().restore(FirewallSnapshot::new(7u8));
    assert!(matches!(refused, Err(ApplyError::ForeignSnapshot)));
}

#[test]
fn a_firewall_without_programs_says_so() {
    let firewall = firewall();
    let status = firewall.status();
    assert!(!status.running);
    assert_eq!(status.pin_path, "/sys/fs/bpf/wafio");
    assert_eq!(firewall.metrics().unwrap().rx_packets, 0);
    assert!(firewall.connections(0).unwrap().is_empty());
    assert!(firewall.bandwidth(0).unwrap().is_empty());
    assert_eq!(firewall.pending_events(), 0);
    assert_eq!(firewall.geo_policy().unwrap(), GeoPolicy::default());
}

/// A map that answers nothing.
struct Unreadable;

fn refused<T>() -> Result<T, MapError> {
    Err(MapError::Missing("unreadable"))
}

impl<K, V> Map<K, V> for Unreadable {
    fn get(&self, _: &K) -> Result<Option<V>, MapError> {
        refused()
    }

    fn insert(&mut self, _: &K, _: &V) -> Result<(), MapError> {
        refused()
    }

    fn insert_new(&mut self, _: &K, _: &V) -> Result<bool, MapError> {
        refused()
    }

    fn remove(&mut self, _: &K) -> Result<bool, MapError> {
        refused()
    }

    fn for_each(&self, _: &mut dyn FnMut(&K, &V)) -> Result<(), MapError> {
        refused()
    }

    fn capacity(&self) -> u32 {
        0
    }
}

#[test]
fn a_table_that_cannot_be_read_is_an_error_and_not_an_empty_list() {
    let mut maps = firewall_maps();
    maps.conntrack = Box::new(Unreadable);
    maps.bandwidth = Box::new(Unreadable);
    maps.geo_blocked = Box::new(Unreadable);
    let firewall = Firewall::from_maps(maps, settings(), None);
    firewall.connections(0).unwrap_err();
    firewall.bandwidth(0).unwrap_err();
    firewall.geo_policy().unwrap_err();
}

#[test]
fn geo_allow_is_announced_only_with_a_database() {
    let without = ["allowlist_ports", "other_protocols", "control_plane_egress"];
    assert_eq!(firewall().features(), without);
    let (_directory, database) = database();
    let with_database = Firewall::from_maps(firewall_maps(), settings(), Some(database));
    assert_eq!(with_database.features()[0], "geo_allow");
    assert_eq!(with_database.features()[1..], without);
}

fn pinned_port(firewall: &Firewall) -> u16 {
    let up = lock(&firewall.inner.up);
    up.as_ref().unwrap().dataplane.control_plane_port
}

#[test]
fn a_pin_remembers_the_port_of_the_control_plane() {
    let firewall = firewall();
    let endpoint: SocketAddr = "203.0.113.1:8443".parse().unwrap();
    assert_eq!(firewall.pin_control_plane(&[endpoint]).unwrap(), [endpoint]);
    assert_eq!(pinned_port(&firewall), 8443);
    firewall.pin_control_plane(&[]).unwrap_err();
    assert_eq!(pinned_port(&firewall), 8443);
}

/// As after a `bring_up`, without a kernel.
fn attach(firewall: &Firewall) {
    let attached = Attached {
        interface_index: 1,
        started_at: Timestamp::ZERO,
        unfiltered: Vec::new(),
    };
    lock(&firewall.inner.up).as_mut().unwrap().attached = Some(attached);
}

/// A legacy filter can be removed under a run.
#[test]
fn an_egress_hook_that_is_gone_refuses_what_needs_it() {
    let firewall = firewall();
    attach(&firewall);
    lock(&firewall.inner.hooks).egress = true;
    let add = || {
        let entries = vec![IpEntry {
            ip: "2001:db8::1".to_owned(),
            ..IpEntry::default()
        }];
        let change = ListChange::AddEgressBlocked(entries);
        firewall.change_list(change).unwrap().errors
    };
    assert_eq!(add(), [""; 0]);

    lock(&firewall.inner.hooks).egress = false;
    let errors = add();
    assert!(
        errors[0].contains("IPv6 egress filtering unavailable"),
        "{errors:?}"
    );
    assert!(!firewall.status().tc_egress_attached);
}

#[test]
fn a_firewall_that_is_down_answers_no_read_and_says_why() {
    let firewall = Firewall::new(
        Settings {
            interface: "eth0".to_owned(),
            ..settings()
        },
        None,
    );
    assert!(!firewall.is_running());
    firewall.blocklist(0).unwrap_err();
    firewall.metrics().unwrap_err();
    firewall.snapshot().unwrap_err();
    firewall.change_list(block("192.0.2.1")).unwrap_err();
    assert!(firewall.features().is_empty());
    let status = firewall.status();
    assert!(!status.running && status.down_reason.is_empty() && status.next_retry_at.is_zero());

    let next = Timestamp::from_unix_nanos(1_700_000_000_500_000_000);
    firewall.set_down("attach XDP: busy", next);
    let status = firewall.status();
    assert_eq!(status.interface, "eth0");
    assert_eq!(status.down_reason, "attach XDP: busy");
    assert_eq!(status.next_retry_at, next);
    assert_eq!(
        status.coverage_warnings,
        ["kernel firewall is not running: attach XDP: busy; next try at 2023-11-14T22:13:20Z"]
    );
    firewall.set_down("", next);
    assert!(firewall.status().down_reason.is_empty());
}

#[test]
fn a_part_that_is_missing_is_added_to_what_the_status_says() {
    let firewall = firewall();
    attach(&firewall);
    let before = firewall.status().coverage_warnings;
    firewall.set_down("attach TC egress: busy", Timestamp::from_unix_nanos(0));
    let warnings = firewall.status().coverage_warnings;
    assert_eq!(warnings[..before.len()], before);
    assert_eq!(
        warnings.last().unwrap(),
        "kernel firewall is incomplete: attach TC egress: busy; next try at 1970-01-01T00:00:00Z"
    );
}

#[test]
fn a_take_down_forgets_the_maps() {
    let firewall = firewall();
    firewall.take_down().unwrap();
    assert!(!firewall.is_running());
    firewall.blocklist(0).unwrap_err();
    firewall.take_down().unwrap();
}

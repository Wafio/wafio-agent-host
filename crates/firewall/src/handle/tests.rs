//! The handle over maps without a kernel.

use std::path::PathBuf;

use wafio_host_bpf::{
    HostMemory, Map, MapError, MapSizes, MemorySource, ScaleSource, XdpMode, fake::firewall_maps,
};
use wafio_host_model::firewall::IpEntry;

use super::*;
use crate::{background::report_end, ranges::tests::database};
use wafio_host_bpf::ReadError;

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
    let _held = lock(&firewall.inner.dataplane);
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
    assert_eq!(firewall().features(), ["allowlist_ports"]);
    let (_directory, database) = database();
    let with_database = Firewall::from_maps(firewall_maps(), settings(), Some(database));
    assert_eq!(with_database.features(), ["geo_allow", "allowlist_ports"]);
}

#[test]
fn a_pin_remembers_the_port_of_the_control_plane() {
    let firewall = firewall();
    let endpoint: SocketAddr = "203.0.113.1:8443".parse().unwrap();
    assert_eq!(firewall.pin_control_plane(&[endpoint]).unwrap(), [endpoint]);
    assert_eq!(lock(&firewall.inner.dataplane).control_plane_port, 8443);
    firewall.pin_control_plane(&[]).unwrap_err();
    assert_eq!(lock(&firewall.inner.dataplane).control_plane_port, 8443);
}

/// A legacy filter can be removed under a run.
#[test]
fn an_egress_hook_that_is_gone_refuses_what_needs_it() {
    let firewall = firewall();
    firewall.inner.running.store(true, Ordering::Release);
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

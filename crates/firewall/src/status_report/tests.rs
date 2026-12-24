//! What the status says of a firewall that runs, lacks something or never started.

use std::time::Duration;

use wafio_host_bpf::{HostMemory, MemorySource, ScaleSource, TcHooks, XdpMode};

use super::*;
use crate::test_support::{dataplane, every_feature, now};

fn settings() -> Settings {
    Settings {
        interface: "eth0".to_owned(),
        xdp_mode: XdpMode::Generic,
        pin_dir: "/sys/fs/bpf/wafio".into(),
        sizes: MapSizes {
            scale: 1.0,
            source: ScaleSource::Forced,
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

fn around<'a>(
    settings: &'a Settings,
    attached: Option<&'a Attached>,
    features: FeatureSet,
) -> Surroundings<'a> {
    Surroundings {
        settings,
        sizes: &settings.sizes,
        attached,
        running: attached.is_some(),
        hooks: TcHooks {
            ingress: attached.is_some(),
            egress: attached.is_some(),
        },
        features,
        counters: Counters {
            lost: 1,
            decode_failures: 2,
            dropped: 3,
        },
        queue_depth: 4,
        events_ended: None,
    }
}

fn warnings(rest: &[&str]) -> Vec<String> {
    BASELINE_COVERAGE_NOTES
        .iter()
        .chain(rest)
        .map(|&warning| warning.to_owned())
        .collect()
}

const DETACHED: [&str; 4] = [
    "IPv6 egress filtering unavailable on attached object",
    "attached objects lack the reply and control-plane exemptions; egress Deny All and wildcard blocklists are refused",
    "TC ingress is not attached",
    "TC egress is not attached",
];

#[test]
fn a_firewall_that_never_attached_has_no_live_parts() {
    let settings = settings();
    let around = around(&settings, None, FeatureSet::default());
    let status = report(&mut dataplane(), &around, &Usage::default(), now());
    assert!(!status.running && !status.xdp_attached && !status.lockout_exemptions);
    assert!(status.config.is_none() && status.port_policies.is_none() && status.jail.is_empty());
    assert_eq!(status.started_at, Timestamp::ZERO);
    assert_eq!((status.geo_mode, status.interface.as_str()), ("", ""));
    assert_eq!(
        (status.xdp_mode, status.pin_path.as_str()),
        ("skb", "/sys/fs/bpf/wafio")
    );
    assert_eq!(status.coverage_warnings, warnings(&DETACHED));
    assert_eq!(
        (
            status.perf_lost_samples,
            status.decode_failures,
            status.queue_dropped,
            status.queue_depth
        ),
        (1, 2, 3, 4)
    );
}

#[test]
fn warnings_name_what_the_objects_lack() {
    let settings = settings();
    let around = around(&settings, None, FeatureSet::default());
    let mut dataplane = dataplane();
    dataplane.maps.allow4 = None;
    dataplane.scoped_skipped = 3;
    let status = report(&mut dataplane, &around, &Usage::default(), now());
    let mut expected = warnings(&DETACHED[..2]);
    expected.extend([
        "attached XDP object predates prefix IP lists; allowlist and blocklist changes are refused until the eBPF \
         objects are updated"
            .to_owned(),
        "3 port-scoped allowlist entries are not enforced: the attached XDP object predates allowlist port scopes; \
         update the eBPF objects with the agent"
            .to_owned(),
        DETACHED[2].to_owned(),
        DETACHED[3].to_owned(),
    ]);
    assert_eq!(status.coverage_warnings, expected);
    assert_eq!(status.allowlist_scoped_skipped, 3);
}

#[test]
fn a_running_firewall_reports_its_maps() {
    let settings = settings();
    let attached = Attached {
        interface_index: 2,
        started_at: now().wall,
        xdp_mode: XdpMode::Driver,
        xdp_lost: false,
        unfiltered: Vec::new(),
    };
    let around = around(&settings, Some(&attached), every_feature());
    let mut dataplane = dataplane();
    dataplane.maps.geo_config = None;
    let later = Now {
        wall: now().wall.checked_add(Duration::from_secs(60)).unwrap(),
        ..now()
    };
    let status = report(&mut dataplane, &around, &Usage::default(), later);
    assert!(status.running && status.tc_egress_attached && status.egress_ipv6_supported);
    assert_eq!(
        (status.interface.as_str(), status.interface_idx),
        ("eth0", 2)
    );
    assert_eq!(status.uptime_seconds, 60.0);
    assert_eq!(status.geo_mode, "block");
    assert_eq!(status.config, Some(Default::default()));
    assert_eq!(status.port_policies.unwrap().count, 0);
    assert_eq!(status.coverage_warnings, warnings(&[]));
}

/// A host whose IPv6 passes unfiltered must not look healthy.
#[test]
fn a_family_that_xdp_passes_unfiltered_is_a_coverage_warning() {
    let settings = settings();
    let attached = Attached {
        interface_index: 2,
        started_at: now().wall,
        xdp_mode: XdpMode::Driver,
        xdp_lost: false,
        unfiltered: vec![UnfilteredFamily {
            family: "IPv6",
            program: "wafio_xdp_ipv6",
            reason: "rejected by the verifier".to_owned(),
        }],
    };
    let around = around(&settings, Some(&attached), every_feature());
    let status = report(&mut dataplane(), &around, &Usage::default(), now());
    assert_eq!(
        status.coverage_warnings,
        warnings(&[
            "XDP does not filter IPv6: wafio_xdp_ipv6 is not armed (rejected by the verifier)"
        ])
    );
}

#[test]
fn an_egress_hook_that_is_gone_takes_with_it_what_needs_it() {
    let settings = settings();
    let attached = Attached {
        interface_index: 2,
        started_at: Timestamp::ZERO,
        xdp_mode: XdpMode::Driver,
        xdp_lost: false,
        unfiltered: Vec::new(),
    };
    let mut around = around(&settings, Some(&attached), every_feature());
    around.hooks.egress = false;
    let status = report(&mut dataplane(), &around, &Usage::default(), now());
    assert!(status.running && status.tc_ingress_attached && !status.tc_egress_attached);
    assert!(!status.egress_ipv6_supported && !status.lockout_exemptions);
    for warning in [DETACHED[0], DETACHED[1], DETACHED[3]] {
        assert!(
            status.coverage_warnings.iter().any(|w| w == warning),
            "{warning}"
        );
    }
}

/// XDP off its interface filters nothing, whatever TC still does.
#[test]
fn a_firewall_that_lost_xdp_is_not_running() {
    let settings = settings();
    let attached = Attached {
        interface_index: 2,
        started_at: now().wall,
        xdp_mode: XdpMode::Driver,
        xdp_lost: true,
        unfiltered: Vec::new(),
    };
    let around = around(&settings, Some(&attached), every_feature());
    let status = report(&mut dataplane(), &around, &Usage::default(), now());
    assert!(!status.running && !status.xdp_attached && status.tc_egress_attached);
    assert_eq!(status.xdp_mode, "driver");
}

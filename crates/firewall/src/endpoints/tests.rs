//! Pinning the control plane.

use wafio_host_bpf::fake::{FakeMap, firewall_maps};

use super::*;
use crate::test_support::Watcher;

fn endpoint(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

#[test]
fn the_new_endpoints_are_added_before_the_old_ones_leave() {
    let pinned = FakeMap::new(MAX_CP_ENDPOINTS as u32);
    let mut maps = firewall_maps();
    maps.cp_endpoints = Some(pinned.boxed());
    pin(&mut maps, &[endpoint("203.0.113.1:443")]).unwrap();
    let watcher = Watcher::default();
    maps.cp_endpoints = maps.cp_endpoints.take().map(|map| watcher.wrap("cp", map));
    let next = [endpoint("203.0.113.2:443"), endpoint("[2001:db8::2]:8443")];
    assert_eq!(pin(&mut maps, &next).unwrap(), next);
    assert_eq!(watcher.log(), ["insert cp", "insert cp", "remove cp"]);
    let (key, value) = pinned.entries()[0];
    assert_eq!((key.port.get(), key.proto, value), (443, PROTO_TCP, 1));
}

#[test]
fn an_unusable_list_keeps_the_previous_endpoints() {
    let pinned = FakeMap::new(MAX_CP_ENDPOINTS as u32);
    let mut maps = firewall_maps();
    maps.cp_endpoints = Some(pinned.boxed());
    pin(&mut maps, &[endpoint("203.0.113.1:443")]).unwrap();
    let many = vec![endpoint("203.0.113.2:443"); MAX_CP_ENDPOINTS + 1];
    for (endpoints, message) in [
        (&[][..], "control-plane endpoints: need 1..16, got 0"),
        (&many[..], "control-plane endpoints: need 1..16, got 17"),
        (
            &[endpoint("203.0.113.2:0")][..],
            "control-plane endpoint \"203.0.113.2:0\" invalid",
        ),
    ] {
        let refused = pin(&mut maps, endpoints).unwrap_err();
        assert_eq!(refused.to_string(), message);
        assert_eq!(pinned.entries().len(), 1);
    }
}

#[test]
fn objects_without_the_map_pin_nothing() {
    let mut maps = firewall_maps();
    maps.cp_endpoints = None;
    assert!(
        pin(&mut maps, &[endpoint("203.0.113.1:443")])
            .unwrap()
            .is_empty()
    );
}

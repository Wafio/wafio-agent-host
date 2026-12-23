//! The XDP and TC objects: TC gets the maps both use from XDP, and the XDP entry program its tail calls.

use std::path::Path;

use aya::{
    Ebpf,
    maps::{MapData, ProgramArray},
};

use super::{Need, Shared, chain, load_programs, open};
use crate::{LoadError, MapSizes, ObjectFeatures, map::map_data};

/// Declared by both objects. A replacement the TC object does not declare is left out.
pub(super) const SHARED: [&str; 10] = [
    "wafio_config",
    "wafio_conntrack",
    "wafio_events",
    "wafio_metrics",
    "wafio_port_policy",
    "wafio_port_policy_config",
    "wafio_egress_blocklist",
    "wafio_cp_endpoints",
    "wafio_dhcp_pending",
    "wafio_dhcp_servers",
];

const TAIL_CALLS: &str = "wafio_xdp_progs";
/// By slot of the tail-call array.
const FAMILY_PROGRAMS: [&str; 2] = ["wafio_xdp_v4", "wafio_xdp_v6"];

#[cfg_attr(not(test), expect(dead_code, reason = "the program types read it"))]
pub(crate) struct FirewallObjects {
    pub(crate) xdp: Ebpf,
    pub(crate) tc: Ebpf,
    /// The kernel empties the array when its last handle closes: keep it as long as the programs.
    pub(crate) tail_calls: ProgramArray<MapData>,
    pub(crate) features: ObjectFeatures,
}

/// Loads every program of both objects, so a refused one leaves no maps behind.
#[cfg_attr(not(test), expect(dead_code, reason = "the program types call it"))]
pub(crate) fn load_firewall(
    xdp_path: &Path,
    tc_path: &Path,
    sizes: &MapSizes,
    pin_dir: &Path,
) -> Result<FirewallObjects, LoadError> {
    let mut xdp = open(xdp_path, &sizes.maps, None)?;
    load_programs(&mut xdp, None, |_| Need::Required)?;
    let maps = SHARED
        .iter()
        .filter_map(|&name| Some((name, map_data(xdp.map(name)?)?)))
        .collect();
    let mut tc = open(tc_path, &sizes.maps, Some(Shared { maps, pin_dir }))?;
    load_programs(&mut tc, None, |_| Need::Required)?;
    let tail_calls = dispatch(&mut xdp, xdp_path)?;
    let features = features(&xdp, &tc);
    Ok(FirewallObjects {
        xdp,
        tc,
        tail_calls,
        features,
    })
}

/// Fills the array the entry program jumps through. An empty slot passes every packet of its family.
fn dispatch(xdp: &mut Ebpf, path: &Path) -> Result<ProgramArray<MapData>, LoadError> {
    let failed = |reason| LoadError::Maps {
        path: path.to_owned(),
        reason,
    };
    let map = xdp
        .take_map(TAIL_CALLS)
        .ok_or_else(|| failed(format!("the object has no map {TAIL_CALLS}")))?;
    let mut tail_calls = ProgramArray::try_from(map).map_err(|error| failed(chain(&error)))?;
    for (slot, name) in (0..).zip(FAMILY_PROGRAMS) {
        let failed = |reason| LoadError::Program {
            program: name.to_owned(),
            reason,
        };
        let program = xdp
            .program(name)
            .ok_or_else(|| failed("the object has no such program".to_owned()))?;
        let fd = program.fd().map_err(|error| failed(chain(&error)))?;
        tail_calls
            .set(slot, fd, 0)
            .map_err(|error| failed(chain(&error)))?;
    }
    tracing::info!("XDP tail-call dispatch armed (v4=idx0, v6=idx1)");
    Ok(tail_calls)
}

fn features(xdp: &Ebpf, tc: &Ebpf) -> ObjectFeatures {
    let in_xdp = |names: &[&str]| names.iter().all(|name| xdp.map(name).is_some());
    ObjectFeatures {
        lockout_exemptions: in_xdp(&["wafio_cp_endpoints"])
            && tc.map("wafio_cp_endpoints").is_some(),
        geo_allow: in_xdp(&["wafio_geo_config", "wafio_geo_cidr4", "wafio_geo_cidr6"]),
        // `wafio_allow_scopes` marks an object whose lookup matches the ports of an entry.
        allowlist_ports: in_xdp(&["wafio_allow4", "wafio_allow6", "wafio_allow_scopes"]),
        // `wafio_packet_abi` marks a TC object that reads IPv6.
        egress_ipv6: tc.map("wafio_packet_abi").is_some(),
    }
}

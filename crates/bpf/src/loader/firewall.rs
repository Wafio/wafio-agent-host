//! The XDP and TC objects: TC gets the maps both use from XDP, and the XDP entry program its tail calls.

use std::{fs, io, os::fd::AsFd, path::Path};

use aya::{
    Ebpf,
    maps::{MapData, ProgramArray},
};

use super::{Need, Shared, chain, declares, load_programs, open};
use crate::{
    DroppedProgram, LoadError, MapSizes, ObjectFeatures, UnfilteredFamily, errno_of,
    firewall_program::CONNECTIONS, map::map_data,
};

/// Declared by both objects. A replacement the TC object does not declare is left out. Both objects must come from
/// releases with the same map flags: a pinned map that differs in them is refused.
pub(super) const SHARED: [&str; 11] = [
    "wafio_config",
    CONNECTIONS,
    INBOUND_FLOWS,
    "wafio_events",
    "wafio_metrics",
    "wafio_port_policy",
    "wafio_port_policy_config",
    "wafio_egress_blocklist",
    "wafio_cp_endpoints",
    "wafio_dhcp_pending",
    "wafio_dhcp_servers",
];

/// The table of inbound flows without a handshake. Both programs use it only while [`INBOUND_FLOWS_SHARED`] is 1.
const INBOUND_FLOWS: &str = "wafio_conntrack_in";
const INBOUND_FLOWS_SHARED: &str = "conntrack_in_shared";

const SHARE_DIR: &str = "load";
const TAIL_CALLS: &str = "wafio_xdp_progs";
/// Each address family and its program, by slot of the tail-call array.
const FAMILIES: [(&str, &str); 2] = [("IPv4", "wafio_xdp_v4"), ("IPv6", "wafio_xdp_v6")];

pub(crate) struct FirewallObjects {
    pub(crate) xdp: Ebpf,
    pub(crate) tc: Ebpf,
    /// The kernel empties the array when its last handle closes: keep it as long as the programs.
    pub(crate) tail_calls: ProgramArray<MapData>,
    /// A handle of its own on the connection table, to pin it when the objects have given their maps away.
    pub(crate) connections: MapData,
    pub(crate) features: ObjectFeatures,
    /// The family programs the kernel refused.
    pub(crate) dropped: Vec<DroppedProgram>,
    pub(crate) unfiltered: Vec<UnfilteredFamily>,
}

/// Loads every program of both objects, so a refused one leaves no maps behind. A family program may be refused: the
/// other family is filtered all the same, and the refused one is in `unfiltered`.
pub(crate) fn load_firewall(
    xdp_path: &Path,
    tc_path: &Path,
    sizes: &MapSizes,
    pin_dir: &Path,
) -> Result<FirewallObjects, LoadError> {
    let both = declares(xdp_path, INBOUND_FLOWS)? && declares(tc_path, INBOUND_FLOWS)?;
    let globals: &[(&str, u32)] = if both {
        &[(INBOUND_FLOWS_SHARED, 1)]
    } else {
        &[]
    };
    let mut xdp = open(xdp_path, &sizes.maps, globals, None)?;
    let dropped = load_programs(&mut xdp, None, |name| {
        if FAMILIES.iter().any(|(_, program)| *program == name) {
            Need::Optional
        } else {
            Need::Required
        }
    })?;
    let maps = SHARED
        .iter()
        .filter_map(|&name| Some((name, map_data(xdp.map(name)?)?)))
        .collect();
    // A directory of their own: the pins of a load leave what a run keeps pinned in `pin_dir` alone.
    let share = pin_dir.join(SHARE_DIR);
    let shared = Shared {
        maps,
        pin_dir: &share,
    };
    let tc = open(tc_path, &sizes.maps, globals, Some(shared));
    match fs::remove_dir(&share) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => {
            tracing::warn!("remove {}: {error}", share.display());
        }
        _ => {}
    }
    let mut tc = tc?;
    load_programs(&mut tc, None, |_| Need::Required)?;
    let connections = handle(&xdp, xdp_path, CONNECTIONS)?;
    let (tail_calls, unfiltered) = dispatch(&mut xdp, xdp_path, &dropped)?;
    let features = features(&xdp, &tc);
    Ok(FirewallObjects {
        xdp,
        tc,
        tail_calls,
        connections,
        features,
        dropped,
        unfiltered,
    })
}

fn handle(object: &Ebpf, path: &Path, name: &str) -> Result<MapData, LoadError> {
    let failed = |reason, errno| LoadError::Maps {
        path: path.to_owned(),
        reason,
        errno,
    };
    let data = object
        .map(name)
        .and_then(map_data)
        .ok_or_else(|| failed(format!("the object has no map {name}"), None))?;
    let fd = data
        .fd()
        .as_fd()
        .try_clone_to_owned()
        .map_err(|error| failed(error.to_string(), error.raw_os_error()))?;
    MapData::from_fd(fd).map_err(|error| failed(chain(&error), errno_of(&error)))
}

/// Fills the array the entry program jumps through.
fn dispatch(
    xdp: &mut Ebpf,
    path: &Path,
    dropped: &[DroppedProgram],
) -> Result<(ProgramArray<MapData>, Vec<UnfilteredFamily>), LoadError> {
    let failed = |reason, errno| LoadError::Maps {
        path: path.to_owned(),
        reason,
        errno,
    };
    let map = xdp
        .take_map(TAIL_CALLS)
        .ok_or_else(|| failed(format!("the object has no map {TAIL_CALLS}"), None))?;
    let mut tail_calls =
        ProgramArray::try_from(map).map_err(|error| failed(chain(&error), errno_of(&error)))?;
    let unfiltered = rearm(xdp, &mut tail_calls, dropped);
    Ok((tail_calls, unfiltered))
}

/// Fills the slot of each family again, but for the refused programs, and returns those left empty.
pub(crate) fn rearm(
    xdp: &Ebpf,
    tail_calls: &mut ProgramArray<MapData>,
    dropped: &[DroppedProgram],
) -> Vec<UnfilteredFamily> {
    arm(dropped, |slot, name| {
        let program = xdp
            .program(name)
            .ok_or_else(|| "the object has no such program".to_owned())?;
        let fd = program.fd().map_err(|error| chain(&error))?;
        tail_calls.set(slot, fd, 0).map_err(|error| chain(&error))
    })
}

/// Fills the slot of each family with `set`. An empty slot passes every packet of its family, so each one left empty
/// is returned and logged.
fn arm(
    dropped: &[DroppedProgram],
    mut set: impl FnMut(u32, &str) -> Result<(), String>,
) -> Vec<UnfilteredFamily> {
    let mut unfiltered = Vec::new();
    for (slot, (family, program)) in (0..).zip(FAMILIES) {
        let armed = match dropped.iter().find(|dropped| dropped.name == program) {
            Some(refused) => Err(refused.reason.clone()),
            None => set(slot, program),
        };
        if let Err(reason) = armed {
            let left = UnfilteredFamily {
                family,
                program,
                reason,
            };
            tracing::error!("{left}");
            unfiltered.push(left);
        }
    }
    if unfiltered.is_empty() {
        tracing::info!("XDP tail-call dispatch armed (v4=idx0, v6=idx1)");
    }
    unfiltered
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
        other_protocols: in_xdp(&["wafio_other_proto"]) && tc.map("wafio_other_proto").is_some(),
        control_plane_egress: tc.map("wafio_agent_uids").is_some(),
    }
}

#[cfg(test)]
mod tests;

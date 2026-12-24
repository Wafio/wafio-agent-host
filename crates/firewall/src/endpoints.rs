//! Pins the addresses of the control plane, which pass before any rule.

use std::{collections::HashSet, net::SocketAddr};

use wafio_host_bpf::{
    FirewallMaps,
    abi::{Be16, CpEndpointKey, IpKey, MAX_CP_ENDPOINTS},
};

use crate::{ApplyError, keys::PROTO_TCP};

#[cfg(test)]
mod tests;

pub(crate) fn key(endpoint: &SocketAddr) -> CpEndpointKey {
    CpEndpointKey {
        ip: IpKey::from(endpoint.ip()),
        port: Be16::from(endpoint.port()),
        proto: PROTO_TCP,
        ..CpEndpointKey::default()
    }
}

fn check(endpoint: &SocketAddr) -> Result<(), ApplyError> {
    // A link-local address with a zone names no interface the map can tell apart.
    let zoned = matches!(endpoint, SocketAddr::V6(v6) if v6.scope_id() != 0);
    if endpoint.port() == 0 || zoned {
        let message = format!("control-plane endpoint \"{endpoint}\" invalid");
        return Err(ApplyError::Endpoints(message));
    }
    Ok(())
}

/// Adds the new endpoints first and removes the old ones after, so the live path is never absent from the map. An
/// empty list is refused: keeping the previous endpoints is safer than none when a lookup fails. Returns nothing
/// pinned when the objects have no map for them.
pub(crate) fn pin(
    maps: &mut FirewallMaps,
    endpoints: &[SocketAddr],
) -> Result<Vec<SocketAddr>, ApplyError> {
    let Some(map) = maps.cp_endpoints.as_mut() else {
        return Ok(Vec::new());
    };
    if endpoints.is_empty() || endpoints.len() > MAX_CP_ENDPOINTS {
        let got = endpoints.len();
        let message = format!("control-plane endpoints: need 1..{MAX_CP_ENDPOINTS}, got {got}");
        return Err(ApplyError::Endpoints(message));
    }
    endpoints.iter().try_for_each(check)?;
    let failed = |source| ApplyError::Map {
        part: "control-plane endpoints",
        source,
    };
    let wanted: HashSet<CpEndpointKey> = endpoints.iter().map(key).collect();
    for key in &wanted {
        map.insert(key, &1).map_err(failed)?;
    }
    let mut stale = Vec::new();
    map.for_each(&mut |key, _| {
        if !wanted.contains(key) {
            stale.push(*key);
        }
    })
    .map_err(failed)?;
    for key in stale {
        map.remove(&key).map_err(failed)?;
    }
    Ok(endpoints.to_vec())
}

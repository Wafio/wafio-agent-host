//! Brings a desired state to the form the loaded objects can enforce.

use wafio_host_model::firewall::DesiredState;

#[cfg(test)]
mod tests;

/// Puts the port-scoped entries of `allowlist_scoped` into the allowlist after the others, drops every scoped entry
/// where the objects cannot match ports (writing it would open every port), and lowers a port scan threshold the
/// dataplane cannot track. Returns how many allowlist entries were left out.
pub(crate) fn prepare(state: &mut DesiredState, scopes_supported: bool) -> usize {
    let lowered = state
        .config
        .as_mut()
        .is_some_and(|config| config.port_scan.normalize());
    if lowered {
        tracing::warn!(
            "[ebpf-grpc] port-scan threshold above 32 unique ports lowered to 32 and set to log only (the dataplane \
             tracks at most 32 ports and only ever logged such a threshold)"
        );
    }

    if state.allowlist.is_none() && state.allowlist_scoped.as_ref().is_none_or(Vec::is_empty) {
        state.allowlist_scoped = None;
        return 0;
    }
    let listed = state.allowlist.take().unwrap_or_default();
    let (mut scoped, mut full): (Vec<_>, Vec<_>) = listed
        .into_iter()
        .partition(|entry| !entry.ports.is_empty());
    let mut malformed = 0;
    for entry in state.allowlist_scoped.take().unwrap_or_default() {
        if entry.ports.is_empty() {
            malformed += 1;
        } else {
            scoped.push(entry);
        }
    }
    if malformed > 0 {
        tracing::warn!("[ebpf-grpc] {malformed} allowlist_scoped entries without ports ignored");
    }
    let mut skipped = malformed;
    if scopes_supported {
        full.append(&mut scoped);
    } else if !scoped.is_empty() {
        tracing::warn!(
            "[ebpf-grpc] allowlist_scoped_skipped={}: the attached XDP object does not match allowlist port scopes; \
             port-scoped entries are not enforced (update the eBPF objects with the agent)",
            scoped.len()
        );
        skipped += scoped.len();
    }
    state.allowlist = Some(full);
    skipped
}

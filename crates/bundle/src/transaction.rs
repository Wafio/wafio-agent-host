//! Writes a checked bundle to its three owners and puts them back when one of them fails.

use std::{sync::Arc, time::SystemTime};

use tracing::warn;
use wafio_host_model::{
    Refusal, Timestamp,
    firewall::{ApplyReport, DesiredState, FirewallSnapshot, GeoMode, HostFacts, check_lockout},
    trace::{EnforcementPolicy, TraceConfig},
};

use crate::{FirewallTarget, PolicyTarget, TargetError, TraceConfigTarget};

const NO_FIREWALL: &str = "firewall unavailable";
const NO_TRACING: &str = "runtime tracing unavailable";

pub(crate) struct Targets {
    pub firewall: Arc<dyn FirewallTarget>,
    pub trace: Arc<dyn TraceConfigTarget>,
    pub policies: Arc<dyn PolicyTarget>,
}

/// What to put back: the parts a write has reached.
#[derive(Default)]
struct Undo {
    firewall: Option<FirewallSnapshot>,
    config: Option<TraceConfig>,
    policies: Option<Vec<EnforcementPolicy>>,
}

impl Targets {
    /// The firewall first, whose refusal comes before any write, then the trace config, then the policies.
    pub fn apply(
        &self,
        state: Option<&DesiredState>,
        policies: Option<Vec<EnforcementPolicy>>,
    ) -> Result<ApplyReport, Refusal> {
        // Refused before the first write: a tracer that did not start takes neither its config nor policies.
        let traces = policies.is_some() || state.is_some_and(|state| state.trace_config.is_some());
        if traces && !self.policies.running() {
            return Err(Refusal::Bundle(NO_TRACING.to_owned()));
        }
        let mut undo = Undo::default();
        let report = self
            .write(state, policies, &mut undo)
            .map_err(|cause| self.roll_back(undo, cause))?;
        for warning in &report.warnings {
            let code = warning.code.as_str();
            warn!(
                "[ebpf-grpc] firewall lockout check: {code}: {}",
                warning.detail
            );
        }
        Ok(report)
    }

    fn write(
        &self,
        state: Option<&DesiredState>,
        policies: Option<Vec<EnforcementPolicy>>,
        undo: &mut Undo,
    ) -> Result<ApplyReport, Refusal> {
        let mut report = ApplyReport::default();
        if let Some(state) = state {
            report = self.write_firewall(state, undo)?;
            if let Some(config) = &state.trace_config {
                let previous = self.trace.config();
                let written = self.trace.set_config(config.clone());
                undo.config = reached(&written).then_some(previous);
                written.map_err(|error| failed(error, NO_TRACING))?;
            }
        }
        if let Some(policies) = policies {
            let previous = self.policies.policies();
            let written = self.policies.replace(policies);
            undo.policies = reached(&written).then_some(previous);
            written.map_err(|error| failed(error, NO_TRACING))?;
        }
        Ok(report)
    }

    fn write_firewall(
        &self,
        state: &DesiredState,
        undo: &mut Undo,
    ) -> Result<ApplyReport, Refusal> {
        let before = match self.firewall.snapshot() {
            Ok(snapshot) => Some(snapshot),
            Err(TargetError::NotRunning(_)) => None,
            // Nothing is written without a way back.
            Err(error) => return Err(Refusal::Bundle(error.to_string())),
        };
        let written = self.firewall.apply_state(state);
        if reached(&written) {
            undo.firewall = before;
        }
        match written {
            Ok(report) => Ok(report),
            Err(TargetError::Refused { code, reason }) => Err(Refusal::State { code, reason }),
            Err(TargetError::NotRunning(_)) => without_firewall(state),
            Err(error) => Err(failed(error, NO_FIREWALL)),
        }
    }

    fn roll_back(&self, undo: Undo, cause: Refusal) -> Refusal {
        let failures: Vec<String> = [
            undo.firewall
                .and_then(|snapshot| self.firewall.restore(snapshot).err()),
            undo.config
                .and_then(|config| self.trace.set_config(config).err()),
            undo.policies
                .and_then(|policies| self.policies.replace(policies).err()),
        ]
        .into_iter()
        .flatten()
        .map(|error| error.to_string())
        .collect();
        if failures.is_empty() {
            return cause;
        }
        Refusal::Degraded {
            cause: cause.to_string(),
            rollback: failures.join("\n"),
        }
    }
}

/// A host without a firewall still refuses a bad state by its code, and takes one that asks nothing of a firewall.
fn without_firewall(state: &DesiredState) -> Result<ApplyReport, Refusal> {
    let host = HostFacts {
        now: Timestamp::from(SystemTime::now()),
        ..HostFacts::default()
    };
    if let Err(findings) = check_lockout(state, &host)
        && let Some(first) = findings.into_iter().next()
    {
        return Err(Refusal::State {
            code: Some(first.code),
            reason: first.detail,
        });
    }
    if asks_firewall(state) {
        return Err(Refusal::Bundle(NO_FIREWALL.to_owned()));
    }
    Ok(ApplyReport::default())
}

fn asks_firewall(state: &DesiredState) -> bool {
    state.config.is_some()
        || state.blocklist.is_some()
        || state.allowlist.is_some()
        || state
            .allowlist_scoped
            .as_ref()
            .is_some_and(|l| !l.is_empty())
        || state.geo_blocked.is_some()
        || !state.geo_allowed.is_empty()
        || GeoMode::parse(&state.geo_mode) == Some(GeoMode::Allow)
        || state.port_policies.is_some()
        || state.port_policy_config.is_some()
        || state.egress_blocklist.is_some()
}

/// Whether a write may have changed its part; a refusal and a part that does not run changed nothing.
fn reached<T>(written: &Result<T, TargetError>) -> bool {
    matches!(written, Ok(_) | Err(TargetError::Failed(_)))
}

fn failed(error: TargetError, unavailable: &str) -> Refusal {
    match error {
        TargetError::NotRunning(_) => Refusal::Bundle(unavailable.to_owned()),
        other => Refusal::RolledBack(other.to_string()),
    }
}

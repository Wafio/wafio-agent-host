//! The firewall, the trace config and the policies as targets of a bundle.

use std::{fmt::Display, net::SocketAddr};

use wafio_host_bundle::{FirewallTarget, PolicyTarget, TargetError, TraceConfigTarget};
use wafio_host_enforce::ReplaceError;
use wafio_host_firewall::{ApplyError, Firewall};
use wafio_host_model::{
    firewall::{ApplyReport, DesiredState, FirewallSnapshot, GuardCode},
    trace::{EnforcementPolicy, TraceConfig},
};
use wafio_host_trace::ConfigError;

use super::{Parts, Tracing};

impl Parts {
    fn running_firewall(&self) -> Result<&Firewall, TargetError> {
        self.firewall
            .as_ref()
            .ok_or(TargetError::NotRunning("the kernel firewall"))
    }

    fn running_tracing(&self) -> Result<&Tracing, TargetError> {
        self.tracing
            .as_ref()
            .ok_or(TargetError::NotRunning("runtime tracing"))
    }
}

impl FirewallTarget for Parts {
    fn snapshot(&self) -> Result<FirewallSnapshot, TargetError> {
        self.running_firewall()?.snapshot().map_err(failed)
    }

    fn restore(&self, snapshot: FirewallSnapshot) -> Result<(), TargetError> {
        self.running_firewall()?.restore(snapshot).map_err(failed)
    }

    fn apply_state(&self, state: &DesiredState) -> Result<ApplyReport, TargetError> {
        let applied = self.running_firewall()?.apply(state);
        applied.map_err(|error| match error {
            ApplyError::Refused(_) | ApplyError::Invalid(_) => refused(&error, error.code()),
            _ => failed(error),
        })
    }

    fn pin_control_plane(&self, endpoints: &[SocketAddr]) -> Result<Vec<SocketAddr>, TargetError> {
        let firewall = self.running_firewall()?;
        firewall.pin_control_plane(endpoints).map_err(failed)
    }
}

impl TraceConfigTarget for Parts {
    fn config(&self) -> TraceConfig {
        let tracing = self.tracing.as_ref();
        tracing.map_or_else(TraceConfig::default, |tracing| tracing.runtime.config())
    }

    fn set_config(&self, config: TraceConfig) -> Result<(), TargetError> {
        let set = self.running_tracing()?.runtime.set_config(config);
        set.map_err(|error| match error {
            ConfigError::Invalid(_) => refused(&error, None),
            ConfigError::Map(_) => failed(error),
        })
    }
}

impl PolicyTarget for Parts {
    fn running(&self) -> bool {
        self.tracing.is_some()
    }

    fn policies(&self) -> Vec<EnforcementPolicy> {
        let tracing = self.tracing.as_ref();
        tracing.map_or_else(Vec::new, |tracing| tracing.enforcer.policies())
    }

    fn replace(&self, policies: Vec<EnforcementPolicy>) -> Result<(), TargetError> {
        let replaced = self.running_tracing()?.enforcer.replace_policies(policies);
        replaced.map(drop).map_err(|error| match error {
            ReplaceError::Invalid { .. } | ReplaceError::Duplicate(_) => refused(&error, None),
            ReplaceError::Kernel(_) => failed(error),
        })
    }
}

fn refused(error: &impl Display, code: Option<GuardCode>) -> TargetError {
    TargetError::Refused {
        code,
        reason: error.to_string(),
    }
}

fn failed(error: impl Display) -> TargetError {
    TargetError::Failed(error.to_string())
}

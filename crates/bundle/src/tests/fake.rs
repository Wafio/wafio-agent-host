//! The three owners without a kernel. The firewall runs the real lockout check before it takes a state.

use std::{
    net::SocketAddr,
    sync::{Mutex, MutexGuard},
};

use wafio_host_model::{
    firewall::{ApplyReport, DesiredState, FeatureSet, FirewallSnapshot, HostFacts, check_lockout},
    trace::{EnforcementPolicy, TraceConfig},
};

use crate::{FirewallTarget, PolicyTarget, TargetError, TraceConfigTarget};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Call {
    Snapshot,
    Apply,
    Restore,
    Pin,
    SetConfig,
    Replace,
}

pub struct World {
    pub firewall: bool,
    pub facts: HostFacts,
    /// What the maps hold.
    pub in_force: Option<DesiredState>,
    /// Every state handed to the firewall.
    pub applied: Vec<DesiredState>,
    /// `false`: the loaded object has no control plane map.
    pub control_plane_map: bool,
    pub pins: Vec<Vec<SocketAddr>>,
    pub tracing: bool,
    pub config: TraceConfig,
    pub policies: Vec<EnforcementPolicy>,
    /// Errors to return, each once.
    pub failures: Vec<(Call, TargetError)>,
    pub calls: Vec<Call>,
}

pub struct Host(Mutex<World>);

impl Host {
    pub fn new() -> Self {
        let features = FeatureSet {
            lockout_exemptions: true,
            geo_allow: true,
            allowlist_ports: true,
            egress_ipv6: true,
            other_protocols: true,
            control_plane_egress: true,
        };
        Self(Mutex::new(World {
            firewall: true,
            facts: HostFacts {
                ssh_ports: vec![22],
                ssh_ports_known: true,
                features,
                ..HostFacts::default()
            },
            in_force: None,
            applied: Vec::new(),
            control_plane_map: true,
            pins: Vec::new(),
            tracing: true,
            config: TraceConfig::default(),
            policies: Vec::new(),
            failures: Vec::new(),
            calls: Vec::new(),
        }))
    }

    /// A host where neither part started.
    pub fn stopped() -> Self {
        let host = Self::new();
        host.world().firewall = false;
        host.world().tracing = false;
        host
    }

    pub fn world(&self) -> MutexGuard<'_, World> {
        self.0.lock().unwrap()
    }

    pub fn fail(&self, call: Call, error: TargetError) {
        self.world().failures.push((call, error));
    }
}

impl World {
    fn take(&mut self, call: Call) -> Option<TargetError> {
        self.calls.push(call);
        let at = self
            .failures
            .iter()
            .position(|(failing, _)| *failing == call)?;
        Some(self.failures.remove(at).1)
    }
}

/// A `Failed` write leaves its part half written, the other errors leave it alone.
fn write<T>(slot: &mut T, value: T, error: Option<TargetError>) -> Result<(), TargetError> {
    if matches!(error, None | Some(TargetError::Failed(_))) {
        *slot = value;
    }
    error.map_or(Ok(()), Err)
}

impl FirewallTarget for Host {
    fn snapshot(&self) -> Result<FirewallSnapshot, TargetError> {
        let mut world = self.world();
        if !world.firewall {
            return Err(TargetError::NotRunning("firewall"));
        }
        match world.take(Call::Snapshot) {
            Some(error) => Err(error),
            None => Ok(FirewallSnapshot::new(world.in_force.clone())),
        }
    }

    fn restore(&self, snapshot: FirewallSnapshot) -> Result<(), TargetError> {
        let mut world = self.world();
        let before = snapshot.into_inner::<Option<DesiredState>>().unwrap();
        let error = world.take(Call::Restore);
        write(&mut world.in_force, before, error)
    }

    fn apply_state(&self, state: &DesiredState) -> Result<ApplyReport, TargetError> {
        let mut world = self.world();
        if !world.firewall {
            return Err(TargetError::NotRunning("firewall"));
        }
        world.applied.push(state.clone());
        // As the firewall knows it: unpinned until a pin went through.
        let mut facts = world.facts.clone();
        facts.control_plane_unpinned &= world.pins.is_empty();
        let warnings = check_lockout(state, &facts).map_err(|mut refusals| {
            let first = refusals.remove(0);
            TargetError::Refused {
                code: Some(first.code),
                reason: first.detail,
            }
        })?;
        let error = world.take(Call::Apply);
        write(&mut world.in_force, Some(state.clone()), error)?;
        Ok(ApplyReport {
            warnings,
            ..ApplyReport::default()
        })
    }

    fn pin_control_plane(&self, endpoints: &[SocketAddr]) -> Result<Vec<SocketAddr>, TargetError> {
        let mut world = self.world();
        if !world.firewall {
            return Err(TargetError::NotRunning("firewall"));
        }
        if let Some(error) = world.take(Call::Pin) {
            return Err(error);
        }
        if !world.control_plane_map {
            return Ok(Vec::new());
        }
        world.pins.push(endpoints.to_vec());
        Ok(endpoints.to_vec())
    }
}

impl TraceConfigTarget for Host {
    fn config(&self) -> TraceConfig {
        self.world().config.clone()
    }

    fn set_config(&self, config: TraceConfig) -> Result<(), TargetError> {
        let mut world = self.world();
        if !world.tracing {
            return Err(TargetError::NotRunning("runtime tracing"));
        }
        let error = world.take(Call::SetConfig);
        write(&mut world.config, config, error)
    }
}

impl PolicyTarget for Host {
    fn running(&self) -> bool {
        self.world().tracing
    }

    fn policies(&self) -> Vec<EnforcementPolicy> {
        self.world().policies.clone()
    }

    fn replace(&self, mut policies: Vec<EnforcementPolicy>) -> Result<(), TargetError> {
        let mut world = self.world();
        if !world.tracing {
            return Err(TargetError::NotRunning("runtime tracing"));
        }
        // What the policy engine fills in.
        for policy in &mut policies {
            if policy.match_comm_mode.is_empty() {
                policy.match_comm_mode = "substring".into();
            }
            policy.resolve_enforcement_mode();
        }
        policies.sort_by_key(|policy| policy.id);
        let error = world.take(Call::Replace);
        write(&mut world.policies, policies, error)
    }
}

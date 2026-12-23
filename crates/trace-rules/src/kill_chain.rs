//! Chains of events whose completion kills the process.

use std::time::Duration;

use serde::Deserialize;
use serde_json::value::RawValue;
use thiserror::Error;
use wafio_host_model::{Timestamp, trace::TraceEvent};

use crate::{
    ChainEvent,
    arm::ArmPlan,
    condition::ConditionSpec,
    dest_scope::SCOPES,
    stage::{StageConditions, flag_operand, list_operand, severity_operand, string_operand},
    wire::{is_object, or_default},
};

const MAX_MESSAGE_BYTES: usize = 1 << 20;
const MAX_CHAINS: usize = 64;
const MAX_STAGES: usize = 8;
const MAX_SPAN: Duration = Duration::from_secs(30 * 60);

/// One enabled chain.
#[derive(Clone, Debug, PartialEq)]
pub struct KillChain {
    id: String,
    name: String,
    scope: Scope,
    max_span: Duration,
    stages: Box<[Stage]>,
    arm: Option<ArmPlan>,
}

/// What a chain follows from one stage to the next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Scope {
    Process,
    Cgroup,
}

#[derive(Clone, Debug, PartialEq)]
struct Stage {
    /// The longest gap to the stage before; the first stage has none.
    within: Duration,
    when: StageConditions,
}

#[derive(Clone, Debug, Default)]
pub struct KillChains {
    pub chains: Vec<KillChain>,
    /// Chains of the message left out: this agent does not know a part of them.
    pub dropped: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum ChainError {
    #[error("invalid correlation enforcement message")]
    Invalid,
}

#[derive(Deserialize)]
struct Message<'a> {
    #[serde(borrow)]
    rules: Option<Vec<&'a RawValue>>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct ChainSpec {
    #[serde(deserialize_with = "or_default")]
    id: String,
    #[serde(deserialize_with = "or_default")]
    name: String,
    #[serde(deserialize_with = "or_default")]
    entity: String,
    /// Nanoseconds, as every duration in the message.
    #[serde(deserialize_with = "or_default")]
    max_span: i64,
    #[serde(deserialize_with = "or_default")]
    stages: Vec<Option<StageSpec>>,
    #[serde(deserialize_with = "or_default")]
    action: String,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct StageSpec {
    #[serde(deserialize_with = "or_default")]
    within: i64,
    #[serde(deserialize_with = "or_default")]
    conditions: Vec<Option<ConditionSpec>>,
}

/// An error means that the message is unusable, and no chain must run.
pub fn parse_kill_chains(message: &[u8]) -> Result<KillChains, ChainError> {
    if message.len() > MAX_MESSAGE_BYTES || !is_object(message) {
        return Err(ChainError::Invalid);
    }
    let message: Message<'_> = serde_json::from_slice(message).map_err(|_| ChainError::Invalid)?;
    let mut parsed = KillChains::default();
    for rule in message.rules.ok_or(ChainError::Invalid)? {
        let chain = (parsed.chains.len() < MAX_CHAINS)
            .then(|| KillChain::read(rule.get()))
            .flatten();
        match chain {
            Some(chain) => parsed.chains.push(chain),
            None => parsed.dropped = parsed.dropped.saturating_add(1),
        }
    }
    Ok(parsed)
}

impl KillChain {
    pub fn id(&self) -> &str {
        &self.id
    }

    /// The name, or the id of a chain without one.
    pub fn label(&self) -> &str {
        if self.name.is_empty() {
            &self.id
        } else {
            &self.name
        }
    }

    /// Whether the event meets a stage as it is, unclassified. Any other event skips the tracker, so a stage that holds
    /// only once classification raised the severity is missed: such a chain advances in the control plane alone.
    pub fn concerns(&self, event: &TraceEvent) -> bool {
        let event = ChainEvent::unclassified(event);
        self.stages.iter().any(|stage| stage.when.hold(&event))
    }

    /// Whether the last stage is one the kernel can deny before it takes effect.
    pub fn can_arm(&self) -> bool {
        self.arm.is_some()
    }

    pub(crate) fn scope(&self) -> Scope {
        self.scope
    }

    pub(crate) fn max_span(&self) -> Duration {
        self.max_span
    }

    pub(crate) fn stage_count(&self) -> usize {
        self.stages.len()
    }

    pub(crate) fn arm_plan(&self) -> Option<&ArmPlan> {
        self.arm.as_ref()
    }

    /// The time the last stage has after the one before it.
    pub(crate) fn last_window(&self) -> Duration {
        self.stages
            .last()
            .map_or(self.max_span, |stage| stage.within)
    }

    pub(crate) fn starts(&self, event: &ChainEvent<'_>) -> bool {
        self.stages
            .first()
            .is_some_and(|stage| stage.when.hold(event))
    }

    /// Whether the event is stage `index` of a chain whose stage before it was met at `since`. An event older than that
    /// does not continue it: the two rings can be read out of order.
    pub(crate) fn continues(&self, index: usize, event: &ChainEvent<'_>, since: Timestamp) -> bool {
        self.stages.get(index).is_some_and(|stage| {
            event.timestamp >= since
                && event.timestamp.saturating_since(since) <= stage.within
                && stage.when.hold(event)
        })
    }

    /// A chain this agent can run, or `None`: not a kill chain, or one it cannot read in full.
    fn read(json: &str) -> Option<Self> {
        if !is_object(json.as_bytes()) {
            return None;
        }
        let spec: ChainSpec = serde_json::from_str(json).ok()?;
        let scope = match spec.entity.as_str() {
            "process" => Scope::Process,
            "cgroup" => Scope::Cgroup,
            _ => return None,
        };
        let max_span = Duration::from_nanos(u64::try_from(spec.max_span).ok()?);
        if spec.id.trim().is_empty()
            || spec.name.trim().is_empty()
            || spec.action != "kill"
            || max_span.is_zero()
            || max_span > MAX_SPAN
            || !(2..=MAX_STAGES).contains(&spec.stages.len())
        {
            return None;
        }
        let last = spec.stages.last()?.as_ref()?;
        let arm = ArmPlan::new(scope == Scope::Process, &last.conditions);
        let stages = spec
            .stages
            .iter()
            .enumerate()
            .map(|(index, stage)| Stage::read(stage.as_ref()?, index == 0, max_span))
            .collect::<Option<_>>()?;
        Some(Self {
            id: spec.id,
            name: spec.name,
            scope,
            max_span,
            stages,
            arm,
        })
    }
}

impl Stage {
    fn read(spec: &StageSpec, first: bool, max_span: Duration) -> Option<Self> {
        let within = Duration::from_nanos(u64::try_from(spec.within).unwrap_or_default());
        let readable = |condition: &Option<ConditionSpec>| condition.as_ref().is_some_and(is_known);
        if spec.conditions.is_empty()
            || !spec.conditions.iter().all(readable)
            || (!first && (within.is_zero() || within > max_span))
        {
            return None;
        }
        let when = StageConditions::compile(spec.conditions.iter().map(Option::as_ref));
        Some(Self { within, when })
    }
}

/// Whether the condition names only what this agent knows.
fn is_known(condition: &ConditionSpec) -> bool {
    let (field, op, value) = (
        condition.field.as_str(),
        condition.op.as_str(),
        &condition.value,
    );
    let equality = matches!(op, "eq" | "neq");
    let takes_list = matches!(op, "in" | "not_in" | "starts_with_any");
    if !(equality || takes_list || matches!(op, "starts_with" | "contains"))
        || value.is_null()
        || (takes_list && !value.is_array())
    {
        return false;
    }
    match field {
        "event_name" | "category" | "comm" | "parent_comm" | "filename" | "addr" => true,
        "severity" => equality && severity_operand(value).is_some(),
        "exe_verified" => equality && flag_operand(value).is_some(),
        "dest_scope" => list_operand(value)
            .unwrap_or_else(|| vec![string_operand(value)])
            .iter()
            .all(|scope| SCOPES.contains(scope)),
        _ => false,
    }
}

#[cfg(test)]
mod tests;

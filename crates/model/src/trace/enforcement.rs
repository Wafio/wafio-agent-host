use serde::Serialize;

use super::{Action, TraceEvent};
use crate::Timestamp;

/// Who carried out an entry of the enforcement log.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EnforcementMode {
    Kernel,
    Userspace,
    /// A kill chain completed.
    Correlation,
    /// A kill the kernel finishes later.
    Deferred,
    /// The late result of a kill that was left to the kernel.
    DeferredOutcome,
}

/// One row of the enforcement log. It carries the policy's labels, because the policy may be gone when someone reads it.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct EnforcementEntry {
    /// Unique in the log: two entries never have the same one.
    pub timestamp: Timestamp,
    pub policy_id: u32,
    pub policy_name: String,
    #[serde(serialize_with = "action_name")]
    pub action: Action,
    pub success: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub failure_reason: String,
    pub mode: EnforcementMode,
    pub event: TraceEvent,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub mitre_technique_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub mitre_technique_name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub mitre_tactic: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub severity: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
}

/// The hit counter of one policy, as the rule statistics report it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct PolicyHits {
    pub policy_id: u32,
    pub hit_count: u64,
}

fn action_name<S: serde::Serializer>(action: &Action, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(action.name())
}

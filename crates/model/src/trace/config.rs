//! Which events the trace pipeline reports.

#![allow(
    unused_variables,
    dead_code,
    reason = "stub: remove with the first real body"
)]

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::wire;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TraceConfig {
    pub enabled: bool,
    /// Names of the enabled kinds.
    #[serde(deserialize_with = "wire::null_as_default")]
    pub event_types: Vec<String>,
    pub min_severity: String,
    /// Leaves out the events of the agent itself.
    pub filter_self: bool,
    /// Refused when not empty.
    #[serde(deserialize_with = "wire::null_as_default")]
    pub filtered_pids: Vec<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq, Error)]
#[error("{0}")]
pub struct TraceConfigError(pub String);

impl TraceConfig {
    pub fn check(&self) -> Result<(), TraceConfigError> {
        todo!()
    }

    /// The bit of each enabled kind, by its id.
    pub fn event_mask(&self) -> u32 {
        todo!()
    }
}

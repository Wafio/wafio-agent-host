//! Which events the trace pipeline reports.

use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::{
    kind::kind_named,
    policy::{check_event_types, check_min_severity},
};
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
        if !self.filtered_pids.is_empty() {
            return Err(TraceConfigError(
                "filtered_pids config is unsupported; use explicit PID filter operations".into(),
            ));
        }
        check_min_severity(&self.min_severity)
            .and_then(|()| check_event_types(&self.event_types))
            .map_err(|refused| TraceConfigError(refused.0))
    }

    /// Bit `id - 1` for each enabled kind; every bit when no kind is named. An unknown name sets none.
    pub fn event_mask(&self) -> u32 {
        if self.event_types.is_empty() {
            return u32::MAX;
        }
        self.event_types
            .iter()
            .filter_map(|name| kind_named(name))
            .fold(0, |mask, kind| mask | 1 << (kind.id - 1))
    }
}

#[cfg(test)]
mod tests;

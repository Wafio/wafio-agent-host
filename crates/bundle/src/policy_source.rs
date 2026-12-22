//! Which policy the host runs, as the agent reports it to the control plane.

use serde::Serialize;
use wafio_host_model::Timestamp;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum PolicyOrigin {
    /// Nothing was applied since the start.
    #[default]
    Default,
    /// The last good state from disk.
    Saved,
    /// A bundle of the control plane.
    Live,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct PolicySource {
    pub source: PolicyOrigin,
    /// Decimal text; empty when the state names none.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub generation: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub saved_at: Option<Timestamp>,
    /// The egress rules let DNS and the control plane through until its endpoints are pinned.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub dns_relaxed: bool,
}

//! The filter of one control plane stream: which events the control plane would neither store nor correlate.

#![allow(
    unused_variables,
    dead_code,
    reason = "stub: remove with the first real body"
)]

use std::{collections::BTreeMap, sync::Arc};

use serde::Serialize;
use thiserror::Error;
use wafio_host_model::trace::{ContainerInfo, TraceEvent};

use crate::ChainEvent;

/// The version of the ingest rules this crate follows. A filter of another revision is not applied.
pub const FORWARD_REVISION: u32 = 6;

/// The default has no rules and no stages: it classifies, and sends what the control plane would store.
#[derive(Clone, Debug, Default)]
pub struct ForwardFilter {
    digest: String,
}

/// The agent sends every event while it holds one of these. The digest goes into the report, so that the control plane
/// does not send the same filter again.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum FilterError {
    #[error("trace forward filter malformed")]
    Invalid { digest: Option<String> },
    #[error("trace forward filter has another revision")]
    RevisionMismatch { digest: String },
    #[error("trace forward filter too large to send")]
    TooLarge { digest: String },
}

/// The filter of the stream that is open now.
#[derive(Clone, Debug, Default)]
pub enum StreamFilter {
    /// None arrived on this stream.
    #[default]
    Off,
    Active(Arc<ForwardFilter>),
    Refused(FilterError),
}

/// A [`StreamFilter`] as the status names it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FilterState {
    #[default]
    Off,
    Active,
    RevisionMismatch,
    TooLarge,
    Invalid,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    Send,
    /// A suppress rule drops it.
    Suppressed {
        rule_id: String,
    },
    /// Neither stored nor correlated. A rule that lowered it still counts a hit.
    NotStored {
        rule_id: Option<String>,
    },
}

/// Goes with every fast batch of a stream.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct ForwardReport {
    /// Empty until a filter arrived.
    pub digest: String,
    /// Hits of the events held back since the last report, by rule id.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub rule_hits: BTreeMap<String, u64>,
}

impl ForwardFilter {
    pub fn parse(message: &[u8]) -> Result<Self, FilterError> {
        todo!()
    }

    pub fn digest(&self) -> &str {
        &self.digest
    }

    pub fn decide(&self, event: &TraceEvent, container: Option<&ContainerInfo>) -> Verdict {
        todo!()
    }

    /// The event as the control plane correlates it. `None` when it drops the event before that.
    pub fn correlation_view<'a>(&self, event: &'a TraceEvent) -> Option<ChainEvent<'a>> {
        todo!()
    }
}

impl StreamFilter {
    /// Empty when nothing names the filter.
    pub fn digest(&self) -> &str {
        match self {
            Self::Off | Self::Refused(FilterError::Invalid { digest: None }) => "",
            Self::Active(filter) => filter.digest(),
            Self::Refused(
                FilterError::Invalid {
                    digest: Some(digest),
                }
                | FilterError::RevisionMismatch { digest }
                | FilterError::TooLarge { digest },
            ) => digest,
        }
    }

    pub fn state(&self) -> FilterState {
        match self {
            Self::Off => FilterState::Off,
            Self::Active(_) => FilterState::Active,
            Self::Refused(FilterError::Invalid { .. }) => FilterState::Invalid,
            Self::Refused(FilterError::RevisionMismatch { .. }) => FilterState::RevisionMismatch,
            Self::Refused(FilterError::TooLarge { .. }) => FilterState::TooLarge,
        }
    }
}

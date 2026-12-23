//! The filter of one control plane stream: which events the control plane would neither store nor correlate.

use std::{borrow::Cow, collections::BTreeMap, fmt::Write, sync::Arc};

use ring::digest::{Context, SHA256};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::value::RawValue;
use thiserror::Error;
use wafio_host_model::trace::{Action, Category, ContainerInfo, Severity, TraceEvent};

use crate::{
    ChainEvent,
    classify::assess,
    condition::ConditionSpec,
    rules::{RuleSet, RuleSpec},
    stage::StageConditions,
    wire::{is_object, or_default},
};

/// The version of the ingest rules this crate follows. A filter of another revision is not applied.
pub const FORWARD_REVISION: u32 = 6;

const MAX_MESSAGE_BYTES: usize = 1 << 20;
/// Half of a SHA-256, written in hex.
const DIGEST_BYTES: usize = 16;

/// The default has no rules and no stages: it classifies, and sends what the control plane would store.
#[derive(Clone, Debug, Default)]
pub struct ForwardFilter {
    digest: String,
    rules: RuleSet,
    /// The conditions of every stage of every chain the control plane correlates.
    stages: Box<[StageConditions]>,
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

#[derive(Deserialize)]
struct Message<'a> {
    #[serde(default, deserialize_with = "or_default")]
    revision: i64,
    #[serde(default, deserialize_with = "or_default")]
    digest: String,
    #[serde(default, borrow, deserialize_with = "present")]
    filter: Option<&'a RawValue>,
    /// Set on a marker that stands for a filter too large to send.
    #[serde(default, deserialize_with = "or_default")]
    disabled: String,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Body {
    #[serde(deserialize_with = "or_default")]
    rules: Vec<Option<RuleSpec>>,
    #[serde(deserialize_with = "or_default")]
    correlation_stages: Vec<Option<Vec<Option<ConditionSpec>>>>,
}

/// Keeps a `null` as the text it is, apart from a missing key.
fn present<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<&'de RawValue>, D::Error> {
    <&RawValue>::deserialize(deserializer).map(Some)
}

impl ForwardFilter {
    pub fn parse(message: &[u8]) -> Result<Self, FilterError> {
        const UNREADABLE: FilterError = FilterError::Invalid { digest: None };
        if message.len() > MAX_MESSAGE_BYTES || !is_object(message) {
            return Err(UNREADABLE);
        }
        let message: Message<'_> = serde_json::from_slice(message).map_err(|_| UNREADABLE)?;
        let digest = message.digest;
        if !message.disabled.is_empty() {
            return Err(if message.filter.is_none() && is_digest(&digest) {
                FilterError::TooLarge { digest }
            } else {
                UNREADABLE
            });
        }
        let filter = message.filter.ok_or(UNREADABLE)?.get();
        if digest_of(message.revision, filter) != digest {
            return Err(UNREADABLE);
        }
        if message.revision != i64::from(FORWARD_REVISION) {
            return Err(FilterError::RevisionMismatch { digest });
        }
        let Some(body) = Body::read(filter) else {
            return Err(FilterError::Invalid {
                digest: Some(digest),
            });
        };
        let stages = body.correlation_stages.into_iter().flatten();
        Ok(Self {
            digest,
            rules: RuleSet::compile(body.rules.into_iter().flatten()),
            stages: stages
                .map(|stage| StageConditions::compile(stage.iter().map(Option::as_ref)))
                .collect(),
        })
    }

    pub fn digest(&self) -> &str {
        &self.digest
    }

    /// `None` states that the event belongs to no container: an event whose container is not known yet is not decided.
    pub fn decide(&self, event: &TraceEvent, container: Option<&ContainerInfo>) -> Verdict {
        // It completes an event that was sent before.
        if event.outcome_update {
            return Verdict::Send;
        }
        let classified = assess(event);
        let ruling = self.rules.apply(event, &classified, container);
        // The id is copied only into a verdict that carries it: most events are sent.
        let rule_id = || ruling.rule_id.map(str::to_owned);
        if ruling.suppressed {
            return Verdict::Suppressed {
                rule_id: rule_id().unwrap_or_default(),
            };
        }
        if stored(event, classified.severity, ruling.severity)
            || self.correlates(event, ruling.severity, &classified.filename)
        {
            Verdict::Send
        } else {
            Verdict::NotStored { rule_id: rule_id() }
        }
    }

    /// The event as the control plane correlates it. `None` when it drops the event before that.
    pub fn correlation_view<'a>(&self, event: &'a TraceEvent) -> Option<ChainEvent<'a>> {
        if event.outcome_update {
            return None;
        }
        let classified = assess(event);
        // The container is looked up when the event is sent, so here no rule on it matches.
        let ruling = self.rules.apply(event, &classified, None);
        (!ruling.suppressed).then(|| ChainEvent::new(event, ruling.severity, classified.filename))
    }

    /// Whether the event meets any stage, and so can move a chain whatever state the control plane holds.
    fn correlates(&self, event: &TraceEvent, severity: Severity, filename: &str) -> bool {
        let event = ChainEvent::new(event, severity, Cow::Borrowed(filename));
        self.stages.iter().any(|stage| stage.hold(&event))
    }
}

impl Body {
    fn read(filter: &str) -> Option<Self> {
        if !is_object(filter.as_bytes()) && filter != "null" {
            return None;
        }
        serde_json::from_str::<Option<Self>>(filter)
            .ok()
            .map(Option::unwrap_or_default)
    }
}

/// What the control plane keeps: everything about processes and security, what the kernel acted on, and what is, or was
/// before the rules, at least of medium severity.
fn stored(event: &TraceEvent, before_rules: Severity, severity: Severity) -> bool {
    event
        .category
        .intersects(Category::PROCESS.union(Category::SECURITY))
        || event.action != Action::Monitor
        || severity.max(before_rules) >= Severity::Medium
}

fn digest_of(revision: i64, filter: &str) -> String {
    let mut hash = Context::new(&SHA256);
    hash.update(format!("{revision}\n").as_bytes());
    hash.update(filter.as_bytes());
    let hash = hash.finish();
    let mut digest = String::new();
    for byte in hash.as_ref().iter().take(DIGEST_BYTES) {
        // Writing to a string does not fail.
        let _ = write!(digest, "{byte:02x}");
    }
    digest
}

fn is_digest(text: &str) -> bool {
    text.len() == DIGEST_BYTES * 2 && text.bytes().all(|byte| byte.is_ascii_hexdigit())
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

#[cfg(test)]
mod tests;

//! Runtime events, the policies matched against them, and the reports about them.

mod config;
mod container;
mod enforcement;
mod event;
mod keep_names;
mod kind;
mod level;
mod observed;
mod policy;

pub use config::{TraceConfig, TraceConfigError};
pub use container::ContainerInfo;
pub use enforcement::{EnforcementEntry, EnforcementMode, PolicyHits};
pub use event::{ActivityOutcome, EventRecord, SignalOutcome, TraceEvent};
pub use keep_names::{ClassCounts, KEEP_DIRECTORY, KEEP_NAME, KEEP_WRITE, KeepNames, QueueClass};
pub use kind::{Category, EVENT_KINDS, EVENTS_LOST, EVENTS_SHED, EventKind, event_kind};
pub use level::{Action, Severity};
pub use observed::{EventMarks, Observed, StandardView};
pub use policy::{CommMatch, EnforcementPolicy, PolicyError, check_policy, match_terms};

#[cfg(test)]
mod tests;

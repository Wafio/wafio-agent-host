//! The severity of an event in its context, before the detection rules.

#![allow(
    unused_variables,
    dead_code,
    reason = "stub: remove with the first real body"
)]

use std::borrow::Cow;

use wafio_host_model::trace::{Severity, TraceEvent};

/// The fields of an event that classification may replace. The rules read these instead of the event's own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Classification<'a> {
    pub severity: Severity,
    /// Absolute paths are clean; empty for the kinds that carry none.
    pub filename: Cow<'a, str>,
    pub args: Cow<'a, str>,
    pub description: Cow<'a, str>,
}

pub fn classify(event: &TraceEvent) -> Classification<'_> {
    todo!()
}

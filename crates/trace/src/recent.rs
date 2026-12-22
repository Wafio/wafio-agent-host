//! The newest events, over all and for each category, for readers on the host.

use std::sync::Arc;

use wafio_host_model::trace::{Category, Severity, TraceEvent};

pub type RecentPage = wafio_host_model::RecentPage<Arc<TraceEvent>>;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RecentQuery {
    /// The `last` of the page before; `None` starts with the newest.
    pub after: Option<u64>,
    pub limit: usize,
    /// Reads the store of that category, whose positions are its own.
    pub category: Option<Category>,
    pub min_severity: Severity,
}

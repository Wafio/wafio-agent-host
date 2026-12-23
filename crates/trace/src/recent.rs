//! The newest events, over all and for each category, for readers on the host.

use std::sync::Arc;

use wafio_host_model::{
    RecentRing,
    trace::{Category, Severity, TraceEvent},
};

#[cfg(test)]
mod tests;

const ALL: usize = 5000;
const PER_CATEGORY: usize = 1000;
/// Those with a ring of their own. An event of several goes to the first.
const CATEGORIES: [Category; 4] = [
    Category::PROCESS,
    Category::FILE,
    Category::NETWORK,
    Category::SECURITY,
];

pub type RecentPage = wafio_host_model::RecentPage<Arc<TraceEvent>>;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RecentQuery {
    /// The position of the page before; `None` reads the newest events. Each category counts its own positions.
    pub after: Option<u64>,
    /// 0 is no limit.
    pub limit: usize,
    /// One of process, file, network and security; anything else reads every event.
    pub category: Option<Category>,
    pub min_severity: Severity,
}

pub(crate) struct Recent {
    all: RecentRing<Arc<TraceEvent>>,
    categories: [RecentRing<Arc<TraceEvent>>; 4],
}

impl Recent {
    pub(crate) fn new() -> Self {
        Self {
            all: RecentRing::new(ALL),
            categories: std::array::from_fn(|_| RecentRing::new(PER_CATEGORY)),
        }
    }

    pub(crate) fn push(&mut self, event: &Arc<TraceEvent>) {
        self.all.push(Arc::clone(event));
        let own = CATEGORIES
            .iter()
            .position(|&category| event.category.intersects(category));
        if let Some(ring) = own.and_then(|index| self.categories.get_mut(index)) {
            ring.push(Arc::clone(event));
        }
    }

    pub(crate) fn page(&self, query: &RecentQuery) -> RecentPage {
        let own = query
            .category
            .and_then(|wanted| CATEGORIES.iter().position(|&category| category == wanted));
        let ring = own.and_then(|index| self.categories.get(index));
        let limit = if query.limit == 0 {
            usize::MAX
        } else {
            query.limit
        };
        ring.unwrap_or(&self.all).page(query.after, limit, |event| {
            event.severity >= query.min_severity
        })
    }
}

//! Which rule hit lists to report: the ones that changed, and all of them from time to time.
//! The control plane sums the counts of one entry over its list, so a list goes whole or not at all.

use std::{
    collections::BTreeMap,
    hash::{DefaultHasher, Hash, Hasher},
    time::Duration,
};

use serde_json::value::RawValue;
use tokio::time::Instant;

/// Repairs a report that was lost unconfirmed.
pub(crate) const FULL_EVERY: Duration = Duration::from_secs(300);

pub(crate) type RuleLists = BTreeMap<&'static str, Box<RawValue>>;

/// The lists of one stream as last reported.
#[derive(Debug, Default)]
pub(crate) struct RuleStatsDelta {
    sent: BTreeMap<&'static str, u64>,
    full_at: Option<Instant>,
}

impl RuleStatsDelta {
    /// The lists to report now; `None` reports nothing. An emptied list gives a report without it.
    pub(crate) fn changed(&mut self, lists: RuleLists, now: Instant) -> Option<RuleLists> {
        let full = self.full_at.is_none_or(|at| now - at >= FULL_EVERY);
        if full {
            self.full_at = Some(now);
        }
        let lists: RuleLists = lists
            .into_iter()
            .filter(|(_, list)| !matches!(list.get(), "[]" | "null"))
            .collect();
        let sums: BTreeMap<&'static str, u64> = lists
            .iter()
            .map(|(name, list)| (*name, sum(list)))
            .collect();
        let emptied = self.sent.keys().any(|name| !sums.contains_key(name));
        let previous = std::mem::replace(&mut self.sent, sums);
        let out: RuleLists = lists
            .into_iter()
            .filter(|(name, _)| full || previous.get(name) != self.sent.get(name))
            .collect();
        (full || emptied || !out.is_empty()).then_some(out)
    }
}

fn sum(list: &RawValue) -> u64 {
    let mut hasher = DefaultHasher::new();
    list.get().hash(&mut hasher);
    hasher.finish()
}

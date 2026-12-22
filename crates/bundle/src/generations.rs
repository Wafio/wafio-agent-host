//! The delivery of each section that is in force, so a reconnect neither repeats nor rewinds one. Kept for the life of
//! the process only.

use std::collections::BTreeMap;

use ring::digest::{Digest, SHA256, digest};
use serde_json::value::RawValue;
use tracing::info;
use wafio_host_model::Refusal;

use crate::sections::Sections;

#[derive(Default)]
pub(crate) struct Generations(BTreeMap<String, (i64, Digest)>);

impl Generations {
    /// `false`: every section of this delivery is in force already.
    pub fn admit(&self, generation: i64, sections: &Sections) -> Result<bool, Refusal> {
        if generation <= 0 {
            let reason = "host bundle requires a positive generation";
            return Err(Refusal::Bundle(reason.to_owned()));
        }
        // An empty bundle goes on to be refused as one.
        let mut duplicate = !sections.is_empty();
        for (kind, raw) in sections {
            let Some((previous, content)) = self.0.get(kind) else {
                duplicate = false;
                continue;
            };
            if generation < *previous {
                let reason = format!("stale {kind} bundle generation");
                return Err(Refusal::Bundle(reason));
            }
            let same = content.as_ref() == fingerprint(raw).as_ref();
            if generation == *previous && !same {
                // The control plane may spell a state differently without a new generation; its latest view counts.
                info!(
                    "[host-bundle] {kind} generation {generation} re-delivered with different content; applying it"
                );
            }
            duplicate &= generation == *previous && same;
        }
        Ok(!duplicate)
    }

    /// Call once the delivery is applied, so a failed one can be sent again.
    pub fn record(&mut self, generation: i64, sections: &Sections) {
        for (kind, raw) in sections {
            self.0.insert(kind.clone(), (generation, fingerprint(raw)));
        }
    }
}

fn fingerprint(raw: &RawValue) -> Digest {
    digest(&SHA256, raw.get().as_bytes())
}

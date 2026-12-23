mod apply;
mod fake;
mod locations;
mod record;
mod restore;
mod rollback;

use std::{path::Path, sync::Arc};

use crate::{Bundles, LastGood, LastGoodPaths};
use fake::Host;

/// The two state locations of a test, each in a directory of its own.
fn paths(dir: &Path) -> LastGoodPaths {
    LastGoodPaths {
        state: dir.join("first/last-good.json"),
        fallback: Some(dir.join("second/last-good.json")),
        shared: Some(dir.join("shared/last-good.json")),
    }
}

/// An agent over `host` that keeps its state under `dir`; a second call is the next start.
fn agent(host: &Arc<Host>, dir: &Path) -> Bundles {
    let last_good = LastGood::new(paths(dir));
    Bundles::new(host.clone(), host.clone(), host.clone(), last_good)
}

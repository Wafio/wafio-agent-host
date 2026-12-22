//! The last firewall state that was applied in full, on disk for the next start.

#![allow(
    unused_variables,
    dead_code,
    reason = "stub: remove with the first real body"
)]

use std::{io, path::PathBuf};

use thiserror::Error;

/// The newer record of the two wins at a restore.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LastGoodPaths {
    pub state: PathBuf,
    /// Survives a restart of the agent, not of the host. Used when `state` cannot be written.
    pub fallback: Option<PathBuf>,
}

pub struct LastGood {
    paths: LastGoodPaths,
}

#[derive(Debug, Error)]
pub enum LastGoodError {
    #[error("{path}: {source}")]
    Io { path: PathBuf, source: io::Error },
    #[error("{path}: {reason}")]
    Invalid { path: PathBuf, reason: String },
}

impl LastGood {
    pub fn new(paths: LastGoodPaths) -> Self {
        Self { paths }
    }
}

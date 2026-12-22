//! The bearer token of one run of the agent.

#![allow(
    unused_variables,
    dead_code,
    reason = "stub: remove with the first real body"
)]

use std::{fmt, path::Path};

use crate::TokenError;

/// 256 random bits as hex text. Compared in constant time.
#[derive(Clone)]
pub struct LocalToken(String);

impl LocalToken {
    /// Writes the token for root, and for `group` when one is given. When that fails the API still runs, closed to all.
    pub fn publish(path: &Path, group: Option<&str>) -> (Self, Result<(), TokenError>) {
        todo!()
    }
}

impl fmt::Debug for LocalToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LocalToken")
    }
}

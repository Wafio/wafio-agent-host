use std::{io, path::PathBuf};

use thiserror::Error;

/// Why a connection cannot be set up. [`run`](crate::run) returns only `Server`: the certificate files are read at each
/// dial, and what is wrong with them is waited out like a failed connection.
#[derive(Debug, Error)]
pub enum SetupError {
    #[error("invalid control plane address {0:?}: want host:port")]
    Server(String),
    #[error("read {path}: {source}")]
    Tls { path: PathBuf, source: io::Error },
    #[error("invalid TLS identity: {0}")]
    Identity(String),
}

use std::{io, path::PathBuf};

use thiserror::Error;

/// Settings no retry can repair. A failed connection is not one: the stream tries again.
#[derive(Debug, Error)]
pub enum SetupError {
    #[error("invalid control plane address {0:?}: want host:port")]
    Server(String),
    #[error("read {path}: {source}")]
    Tls { path: PathBuf, source: io::Error },
    #[error("invalid TLS identity: {0}")]
    Identity(String),
}

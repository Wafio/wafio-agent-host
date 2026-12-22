use std::{io, path::PathBuf};

use thiserror::Error;

#[derive(Debug, Error)]
pub enum TokenError {
    #[error("write {path}: {source}")]
    Write { path: PathBuf, source: io::Error },
    #[error("unknown group {0:?}")]
    Group(String),
}

#[derive(Debug, Error)]
pub enum ServeError {
    #[error("local API: {0}")]
    Accept(#[from] io::Error),
}

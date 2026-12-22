use std::io;

use thiserror::Error;
use wafio_host_bpf::MapError;
use wafio_host_model::trace::TraceConfigError;

#[derive(Debug, Error)]
pub enum StartError {
    #[error(transparent)]
    Map(#[from] MapError),
    #[error("start the ring readers: {0}")]
    Reader(#[from] io::Error),
}

#[derive(Debug, Error)]
pub enum ConfigError {
    /// Nothing was changed.
    #[error(transparent)]
    Invalid(#[from] TraceConfigError),
    #[error("write the trace config: {0}")]
    Map(#[from] MapError),
}

#[derive(Debug, Error)]
pub enum StopError {
    #[error("ring reader {0} panicked")]
    Reader(&'static str),
}

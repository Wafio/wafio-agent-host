use thiserror::Error;
use wafio_host_bpf::MapError;

/// Every bad entry stops the agent: a protection that silently does not apply is worse.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum SettingsError {
    #[error("invalid protected process name {name:?}: {reason}")]
    Name { name: String, reason: &'static str },
    #[error("invalid protected executable path {path:?}: {reason}")]
    ExePath { path: String, reason: &'static str },
    #[error("{variable}: invalid boolean {value:?}")]
    Boolean {
        variable: &'static str,
        value: String,
    },
}

#[derive(Debug, Error)]
pub enum StartError {
    #[error("protected-process set: {0}")]
    Map(#[from] MapError),
}

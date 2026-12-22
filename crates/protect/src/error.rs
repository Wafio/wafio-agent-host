use thiserror::Error;
use wafio_host_bpf::MapError;

/// Every bad entry stops the agent: a protection that silently does not apply is worse.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum SettingsError {
    /// One line for each refused entry.
    #[error("{}", .0.join("\n"))]
    Refused(Vec<String>),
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

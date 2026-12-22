use thiserror::Error;
use wafio_host_bpf::MapError;
use wafio_host_model::trace::PolicyError;

#[derive(Debug, Error)]
pub enum ReplaceError {
    /// The policies before stay in force.
    #[error("policy {id}: {source}")]
    Invalid { id: u32, source: PolicyError },
    #[error("policy {0} is listed twice")]
    Duplicate(u32),
    /// The kernel may hold a part of the new rules.
    #[error("write the kernel rules: {0}")]
    Kernel(#[from] MapError),
}

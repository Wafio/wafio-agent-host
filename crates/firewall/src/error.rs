use std::io;

use thiserror::Error;
use wafio_host_bpf::{AttachError, DetachError, MapError};
use wafio_host_model::firewall::{GuardCode, GuardFinding};

/// What a call that needs the maps says while the firewall is down.
pub(crate) const NOT_RUNNING: &str = "the firewall is not running";

pub(crate) fn not_running() -> MapError {
    MapError::Io(io::Error::other(NOT_RUNNING))
}

#[derive(Debug, Error)]
pub enum StartError {
    #[error(transparent)]
    Attach(#[from] AttachError),
    #[error(transparent)]
    Map(#[from] MapError),
    #[error("start the event reader: {0}")]
    Reader(#[from] io::Error),
    #[error("the firewall is already running")]
    Running,
}

#[derive(Debug, Error)]
pub enum ApplyError {
    /// No map was changed.
    #[error("{}", first_detail(.0))]
    Refused(Vec<GuardFinding>),
    /// A value the maps cannot hold; no map was changed.
    #[error("{0}")]
    Invalid(String),
    /// Some maps may hold the new state: the caller restores its snapshot.
    #[error("{part}: {source}")]
    Map {
        part: &'static str,
        source: MapError,
    },
    /// The control plane has no address that could be pinned.
    #[error("{0}")]
    Endpoints(String),
    /// The snapshot was not made by this crate.
    #[error("the snapshot is not one of the firewall")]
    ForeignSnapshot,
}

#[derive(Debug, Error)]
pub enum LocalError {
    #[error("{}", .0.detail)]
    Refused(GuardFinding),
    /// A value the maps cannot hold; no map was changed.
    #[error("{0}")]
    Invalid(String),
    /// Would block an address of this host, or the loopback.
    #[error("{0}")]
    LocalAddress(String),
    /// The country lists cannot be changed on the host while allow mode is on.
    #[error("geo allow mode is active; change countries from the control plane")]
    GeoAllowActive,
    /// The maps could not be read; no map was changed.
    #[error(transparent)]
    Map(#[from] MapError),
    /// A map refused the write of a setting.
    #[error(transparent)]
    Write(MapError),
}

#[derive(Debug, Error)]
pub enum StopError {
    #[error(transparent)]
    Detach(#[from] DetachError),
    #[error("the event reader panicked")]
    Reader,
}

impl ApplyError {
    /// The code of the first refusal; [`Invalid`](Self::Invalid) has none.
    pub fn code(&self) -> Option<GuardCode> {
        match self {
            Self::Refused(findings) => findings.first().map(|finding| finding.code),
            _ => None,
        }
    }
}

fn first_detail(findings: &[GuardFinding]) -> &str {
    findings
        .first()
        .map_or("refused", |finding| &finding.detail)
}

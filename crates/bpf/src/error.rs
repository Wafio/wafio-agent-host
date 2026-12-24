use std::{error::Error, io, path::PathBuf};

use rustix::io::Errno;
use thiserror::Error;

/// The kernel's own `ENOTSUPP`, which has no constant in userspace.
const ENOTSUPP: i32 = 524;

/// A failure that another try can pass: memory, space or an object somebody else still holds.
fn transient(errno: i32) -> bool {
    [
        Errno::NOMEM,
        Errno::NOSPC,
        Errno::AGAIN,
        Errno::BUSY,
        Errno::EXIST,
    ]
    .iter()
    .any(|held| held.raw_os_error() == errno)
}

/// The kernel says the host cannot do what was asked. `ERANGE` and `EINVAL`: a driver refuses the MTU or the mode.
fn refused_for_good(errno: i32) -> bool {
    errno == ENOTSUPP
        || [Errno::OPNOTSUPP, Errno::NOENT, Errno::RANGE, Errno::INVAL]
            .iter()
            .any(|refused| refused.raw_os_error() == errno)
}

/// The errno the kernel answered with. A pinned map that does not fit counts as one that is in the way.
pub(crate) fn errno_of(error: &(dyn Error + 'static)) -> Option<i32> {
    let mut next = Some(error);
    while let Some(error) = next {
        if let Some(errno) = error
            .downcast_ref::<io::Error>()
            .and_then(io::Error::raw_os_error)
        {
            return Some(errno);
        }
        if matches!(
            error.downcast_ref::<aya::maps::MapError>(),
            Some(aya::maps::MapError::IncompatiblePinnedMap { .. })
        ) {
            return Some(Errno::EXIST.raw_os_error());
        }
        next = error.source();
    }
    None
}

#[derive(Debug, Error)]
pub enum SizingError {
    /// Holds the refused setting; the caller names it in its message.
    #[error("want auto or a number above 0 and at most 1")]
    Scale(String),
}

#[derive(Debug, Error)]
pub enum LoadError {
    #[error("read {}: {source}", path.display())]
    Read { path: PathBuf, source: io::Error },
    #[error("parse {}: {reason}", path.display())]
    Parse {
        path: PathBuf,
        reason: String,
        errno: Option<i32>,
    },
    #[error("pin directory {}: {source}", path.display())]
    PinDir { path: PathBuf, source: io::Error },
    #[error("create the maps of {}: {reason}", path.display())]
    Maps {
        path: PathBuf,
        reason: String,
        errno: Option<i32>,
    },
    /// `reason` ends with the last lines of the verifier log.
    #[error("load program {program}: {reason}")]
    Program {
        program: String,
        reason: String,
        errno: Option<i32>,
    },
}

impl LoadError {
    /// Whether a load that failed like this fails again until something on the host changes.
    pub fn is_lasting(&self) -> bool {
        match self {
            // A pin that fails has no errno of its own, and one of the directory says what is wrong.
            Self::PinDir { source, .. } => source.raw_os_error().is_none_or(refused_for_good),
            Self::Read { source, .. } => !source.raw_os_error().is_some_and(transient),
            Self::Parse { errno, .. } | Self::Maps { errno, .. } | Self::Program { errno, .. } => {
                !errno.is_some_and(transient)
            }
        }
    }
}

#[derive(Debug, Error)]
pub enum AttachError {
    #[error("interface {0}: not found")]
    Interface(String),
    #[error("attach {program}: {reason}")]
    Program {
        program: String,
        reason: String,
        errno: Option<i32>,
    },
    #[error("netlink: {0}")]
    Netlink(String),
    /// Gone, or its name is another interface's by now; a renamed interface keeps its index and its hooks.
    #[error("the interface is gone or was made again{}", parenthesised(.0))]
    InterfaceReplaced(Option<String>),
    #[error("the firewall is not running")]
    NotRunning,
    /// What a start would fail on, found without loading anything.
    #[error("{0}")]
    Preflight(String),
}

fn parenthesised(why: &Option<String>) -> String {
    why.as_ref()
        .map_or_else(String::new, |why| format!(" ({why})"))
}

impl AttachError {
    pub fn is_lasting(&self) -> bool {
        matches!(self, Self::Program { errno: Some(errno), .. } if refused_for_good(*errno))
    }

    pub(crate) fn is_transient(&self) -> bool {
        matches!(self, Self::Program { errno: Some(errno), .. } if transient(*errno))
    }
}

#[derive(Debug, Error)]
pub enum DetachError {
    #[error("netlink: {0}")]
    Netlink(String),
}

#[derive(Debug, Error)]
pub enum MapError {
    /// E2BIG, or ENOSPC from an LPM trie: every slot is taken.
    #[error("map is full")]
    Full,
    #[error("the object has no map {0}")]
    Missing(&'static str),
    #[error("map {name}: {reason}")]
    Layout { name: &'static str, reason: String },
    /// The table a run leaves pinned for the next one.
    #[error("{0}")]
    Pinned(String),
    #[error("map: {0}")]
    Io(#[from] io::Error),
}

#[derive(Debug, Error)]
pub enum ReadError {
    #[error("poll: {0}")]
    Poll(io::Error),
}

#[cfg(test)]
mod tests {
    use super::*;

    fn program(errno: Errno) -> AttachError {
        AttachError::Program {
            program: "XDP to eth0".to_owned(),
            reason: "refused".to_owned(),
            errno: Some(errno.raw_os_error()),
        }
    }

    fn object(errno: Option<Errno>) -> LoadError {
        LoadError::Program {
            program: "wafio_xdp_firewall".to_owned(),
            reason: "refused".to_owned(),
            errno: errno.map(Errno::raw_os_error),
        }
    }

    #[test]
    fn a_start_fails_for_good_only_where_the_host_would_refuse_it_again() {
        assert!(object(Some(Errno::ACCESS)).is_lasting());
        assert!(object(None).is_lasting());
        assert!(!object(Some(Errno::NOMEM)).is_lasting());
        for errno in [Errno::OPNOTSUPP, Errno::RANGE, Errno::INVAL] {
            assert!(program(errno).is_lasting(), "{errno}");
        }
        for errno in [Errno::BUSY, Errno::PERM] {
            assert!(!program(errno).is_lasting(), "{errno}");
        }
        assert!(!AttachError::Interface("eth9".to_owned()).is_lasting());
        assert!(!AttachError::InterfaceReplaced(None).is_lasting());
        let pins = |source| LoadError::PinDir {
            path: "/sys/fs/bpf/wafio".into(),
            source,
        };
        assert!(pins(Errno::NOENT.into()).is_lasting());
        assert!(!pins(Errno::PERM.into()).is_lasting());
    }

    #[test]
    fn the_errno_comes_from_the_cause() {
        let cause = aya::sys::SyscallError {
            call: "BPF_LINK_CREATE",
            io_error: Errno::BUSY.into(),
        };
        let error = aya::programs::ProgramError::SyscallError(cause);
        assert_eq!(errno_of(&error), Some(Errno::BUSY.raw_os_error()));
        assert_eq!(errno_of(&io::Error::other("no number")), None);
    }

    #[test]
    fn a_replaced_interface_says_why() {
        assert_eq!(
            AttachError::InterfaceReplaced(None).to_string(),
            "the interface is gone or was made again"
        );
        assert_eq!(
            AttachError::InterfaceReplaced(Some("attach XDP".to_owned())).to_string(),
            "the interface is gone or was made again (attach XDP)"
        );
    }
}

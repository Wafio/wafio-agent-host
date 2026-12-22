use std::{io, path::PathBuf};

use thiserror::Error;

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
    Parse { path: PathBuf, reason: String },
    #[error("pin directory {}: {source}", path.display())]
    PinDir { path: PathBuf, source: io::Error },
    #[error("create the maps of {}: {reason}", path.display())]
    Maps { path: PathBuf, reason: String },
    /// `reason` ends with the last lines of the verifier log.
    #[error("load program {program}: {reason}")]
    Program { program: String, reason: String },
}

#[derive(Debug, Error)]
pub enum AttachError {
    #[error("interface {0}: not found")]
    Interface(String),
    #[error("attach {program}: {reason}")]
    Program { program: String, reason: String },
    #[error("netlink: {0}")]
    Netlink(String),
}

#[derive(Debug, Error)]
pub enum DetachError {
    #[error("detach {0}")]
    Programs(String),
    #[error("netlink: {0}")]
    Netlink(String),
    #[error("remove pin directory {}: {source}", path.display())]
    PinDir { path: PathBuf, source: io::Error },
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
    #[error("map: {0}")]
    Io(#[from] io::Error),
}

#[derive(Debug, Error)]
pub enum ReadError {
    #[error("poll: {0}")]
    Poll(io::Error),
    #[error("perf buffer of CPU {cpu}: {source}")]
    Perf { cpu: u32, source: io::Error },
}

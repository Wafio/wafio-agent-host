//! Which processes to protect, from the flags and the environment.

#![allow(
    unused_variables,
    dead_code,
    reason = "stub: remove with the first real body"
)]

use std::path::PathBuf;

use crate::SettingsError;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProtectSettings {
    /// File names of root daemons in the system directories.
    pub names: Vec<String>,
    /// Absolute paths, protected whatever user runs them.
    pub exe_paths: Vec<PathBuf>,
    /// Drops the built-in entries. Ignored when no entry of the operator is left.
    pub replace_defaults: bool,
}

/// `None` is a flag that was not given.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProtectFlags {
    pub names: Option<Vec<String>>,
    pub exe_paths: Option<Vec<String>>,
    pub replace_defaults: Option<bool>,
}

/// The texts of the environment; `None` is unset.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProtectValues {
    pub names: Option<String>,
    pub exe_paths: Option<String>,
    pub replace_defaults: Option<String>,
}

impl ProtectSettings {
    /// A given flag wins over its environment value.
    pub fn resolve(flags: ProtectFlags, values: ProtectValues) -> Result<Self, SettingsError> {
        todo!()
    }
}

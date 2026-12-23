//! Which processes to protect, from the flags and the environment, and which entries are refused.

use std::path::PathBuf;

use wafio_host_brand::env_key;

use crate::{SettingsError, exe_link};

/// NAME_MAX: no basename is longer.
const MAX_NAME_BYTES: usize = 255;
/// PATH_MAX without the final NUL.
const MAX_PATH_BYTES: usize = 4095;
/// Entries of one list; the kernel set holds 1024 processes, so more is a mistake.
const MAX_ENTRIES: usize = 256;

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
        let exe_paths = list(flags.exe_paths, values.exe_paths);
        let replace_defaults = match flags.replace_defaults {
            Some(replace) => replace,
            None => replace_from_environment(values.replace_defaults.as_deref())?,
        };
        let settings = Self {
            names: list(flags.names, values.names),
            exe_paths: exe_paths.into_iter().map(PathBuf::from).collect(),
            replace_defaults,
        };
        let refused = settings.refused();
        if refused.is_empty() {
            Ok(settings)
        } else {
            Err(SettingsError::Refused(refused))
        }
    }

    /// One line for each entry that is refused, and for a replacement with nothing in its place.
    pub(crate) fn refused(&self) -> Vec<String> {
        let mut lines = Vec::new();
        for (list, count) in [
            ("process names", self.names.len()),
            ("exe paths", self.exe_paths.len()),
        ] {
            if count > MAX_ENTRIES {
                lines.push(format!(
                    "protected {list}: {count} entries, at most {MAX_ENTRIES} allowed"
                ));
            }
        }
        for (index, name) in self.names.iter().enumerate() {
            if let Err(reason) = checked_name(name) {
                lines.push(format!("protected process name #{}: {reason}", index + 1));
            }
        }
        for (index, path) in self.exe_paths.iter().enumerate() {
            if let Err(reason) = checked_path(&path.to_string_lossy()) {
                lines.push(format!("protected exe path #{}: {reason}", index + 1));
            }
        }
        // Would leave only init and the agent protected.
        if self.replace_defaults && self.names.is_empty() && self.exe_paths.is_empty() {
            lines.push(
                "replace defaults requested but no protected process names or exe paths configured; \
                 the built-in list would be removed with nothing in its place"
                    .to_owned(),
            );
        }
        lines
    }
}

/// Items are trimmed and an empty one ("a,,b") is kept, so it is refused and not dropped in silence.
fn list(flag: Option<Vec<String>>, value: Option<String>) -> Vec<String> {
    let trimmed = |item: &str| item.trim().to_owned();
    match flag {
        Some(items) => items.iter().map(|item| trimmed(item)).collect(),
        None => value
            .filter(|value| !value.trim().is_empty())
            .map(|value| value.split(',').map(trimmed).collect())
            .unwrap_or_default(),
    }
}

fn replace_from_environment(value: Option<&str>) -> Result<bool, SettingsError> {
    match value.map(str::trim).unwrap_or_default() {
        "" | "0" | "f" | "F" | "false" | "FALSE" | "False" => Ok(false),
        "1" | "t" | "T" | "true" | "TRUE" | "True" => Ok(true),
        other => Err(SettingsError::Boolean {
            variable: env_key!("PROTECTED_REPLACE_DEFAULTS"),
            value: other.to_owned(),
        }),
    }
}

/// The trimmed basename, or why it is not one.
pub(crate) fn checked_name(raw: &str) -> Result<&str, String> {
    let name = raw.trim();
    let reason = match name {
        "" => return Err("empty entry".to_owned()),
        _ if name.len() > MAX_NAME_BYTES => return Err(too_long(name, MAX_NAME_BYTES)),
        "." | ".." => "path traversal component, not an executable name",
        _ if name.contains(['/', '\\']) => {
            "must be an executable basename, not a path (use the exe paths setting for exact paths)"
        }
        _ if name.contains(char::is_control) => "contains control characters",
        _ => return Ok(name),
    };
    Err(format!("{name:?}: {reason}"))
}

/// The trimmed path, or why no `/proc/<pid>/exe` link could equal it: the kernel reports them absolute and canonical.
pub(crate) fn checked_path(raw: &str) -> Result<&str, String> {
    let path = raw.trim();
    let reason = match path {
        "" => return Err("empty entry".to_owned()),
        _ if path.len() > MAX_PATH_BYTES => return Err(too_long(path, MAX_PATH_BYTES)),
        _ if path.contains(char::is_control) => "contains control characters",
        _ if !path.starts_with('/') => "must be an absolute path",
        _ if path.split('/').any(|part| part == "..") => "path traversal (\"..\") not allowed",
        _ if path.ends_with('/') => "must name an executable file, not a directory",
        _ => {
            let canonical = exe_link::clean(path.as_bytes());
            if canonical == path.as_bytes() {
                return Ok(path);
            }
            let canonical = String::from_utf8_lossy(&canonical);
            return Err(format!(
                "{path:?}: not in canonical form (use {canonical:?})"
            ));
        }
    };
    Err(format!("{path:?}: {reason}"))
}

fn too_long(entry: &str, limit: usize) -> String {
    let start: String = entry.chars().take(32).collect();
    format!("{start:?}...: longer than {limit} bytes")
}

#[cfg(test)]
mod tests;

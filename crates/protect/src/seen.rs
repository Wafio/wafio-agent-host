//! What the refreshes verified, for a replaced binary that keeps a name.

use std::{
    collections::BTreeMap,
    ffi::{OsStr, OsString},
    sync::{Arc, PoisonError, RwLock},
};

use crate::trust::FileInfo;

/// The files the refreshes verified, by protected path. A package upgrade can keep a replaced file under a backup name,
/// so a deleted image that still has a name counts only when it is one of these. Only root can add one.
#[derive(Clone, Debug, Default)]
pub(crate) struct Seen(Arc<RwLock<BTreeMap<OsString, Vec<FileInfo>>>>);

impl Seen {
    pub fn holds(&self, path: &OsStr, file: &FileInfo) -> bool {
        let seen = self.0.read().unwrap_or_else(PoisonError::into_inner);
        seen.get(path)
            .is_some_and(|files| files.iter().any(|one| one.same_file(file)))
    }

    /// Nothing is forgotten: a process can be refused for a while, as when traced, and still run the file.
    pub fn remember<'a>(&self, verified: impl IntoIterator<Item = (&'a OsString, FileInfo)>) {
        let mut seen = self.0.write().unwrap_or_else(PoisonError::into_inner);
        for (path, file) in verified {
            let files = seen.entry(path.clone()).or_default();
            if !files.iter().any(|one| one.same_file(&file)) {
                files.push(file);
            }
        }
    }
}

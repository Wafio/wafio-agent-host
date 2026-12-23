//! Where each configured exe path leads inside init's root: `/proc/<pid>/exe` shows the resolved path, never the
//! configured one, and the walk that resolves it also says which file may be at the end of it.

use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{OsStr, OsString},
    os::fd::{AsFd, BorrowedFd},
    path::Path,
};

use crate::{
    exe_link::{ExeLink, marked_deleted},
    host::Host,
    roster::Roster,
    seen::Seen,
    trust::FileInfo,
    trusted_path::{WalkError, walk},
};

#[derive(Clone, Debug, Default)]
pub(crate) struct ExeWalk {
    /// Where the path leads, with no link left in it.
    pub lead: Option<OsString>,
    /// The file there, when it and the way to it are root's alone.
    pub file: Option<FileInfo>,
    /// The directory that holds it, on the same terms: a replaced binary is compared with this.
    pub dir: Option<FileInfo>,
    /// What stopped the walk of the path.
    pub untrusted: Option<OsString>,
    /// What stopped the walk of its directory.
    pub dir_stop: Option<OsString>,
}

/// A configured path that was never walked verifies nothing.
const NOT_WALKED: ExeWalk = ExeWalk {
    lead: None,
    file: None,
    dir: None,
    untrusted: None,
    dir_stop: None,
};

#[derive(Debug, Default)]
pub(crate) struct Leads {
    /// The file a configured path leads to now, to that path.
    by_target: BTreeMap<OsString, OsString>,
    /// What stopped the walk of a path with something at its end: no lead and no image for it.
    pub untrusted: BTreeSet<OsString>,
    pub walked: BTreeMap<OsString, ExeWalk>,
    /// Shared by the walks of one set.
    pub seen: Seen,
}

impl Leads {
    /// Empty when init's root cannot be opened.
    pub fn walk(host: &Host, roster: &Roster) -> Self {
        let mut leads = Self::default();
        let Ok(root) = host.open_init_root() else {
            return leads;
        };
        for path in &roster.exes {
            let found = walk_exe(host, root.as_fd(), path);
            leads.untrusted.extend(found.untrusted.clone());
            if let Some(lead) = &found.lead
                && lead != path
                && !roster.exes.contains(lead)
            {
                leads.by_target.insert(lead.clone(), path.clone());
            }
            leads.walked.insert(path.clone(), found);
        }
        leads
    }

    /// The walk of `exe` when it is a configured path.
    pub fn walk_of(&self, roster: &Roster, exe: &OsStr) -> Option<&ExeWalk> {
        roster
            .exes
            .contains(exe)
            .then(|| self.walked.get(exe).unwrap_or(&NOT_WALKED))
    }

    /// A link that is the file a configured path leads to, as that path; any other link as it is.
    pub fn configured_link(&self, link: OsString) -> OsString {
        let parsed = ExeLink::parse(&link);
        match self.by_target.get(&parsed.path) {
            Some(configured) if parsed.deleted => marked_deleted(configured),
            Some(configured) => configured.clone(),
            None => link,
        }
    }

    /// Each configured path that leads elsewhere, with where it leads.
    pub fn targets(&self) -> impl Iterator<Item = (&OsStr, &OsStr)> {
        self.by_target
            .iter()
            .map(|(target, path)| (path.as_os_str(), target.as_os_str()))
    }
}

fn walk_exe(host: &Host, root: BorrowedFd<'_>, path: &OsStr) -> ExeWalk {
    let mut found = ExeWalk::default();
    match walk(&host.trust, root, path) {
        Ok((file, lead)) => {
            found.lead = Some(lead);
            found.file = FileInfo::of_fd(file.as_fd());
        }
        Err(WalkError::Untrusted(stop)) => found.untrusted = Some(stop),
        Err(WalkError::Failed(_)) => {}
    }
    // A path with no file at its end (a replaced binary still runs from there) leads where its directory does.
    let held = Path::new(found.lead.as_deref().unwrap_or(path));
    let Some(parent) = held.parent() else {
        return found;
    };
    match walk(&host.trust, root, parent.as_os_str()) {
        Ok((dir, resolved)) => {
            found.dir = FileInfo::of_fd(dir.as_fd());
            if found.lead.is_none()
                && found.untrusted.is_none()
                && let Some(name) = Path::new(path).file_name()
            {
                found.lead = Some(Path::new(&resolved).join(name).into());
            }
        }
        Err(WalkError::Untrusted(stop)) => found.dir_stop = Some(stop),
        Err(WalkError::Failed(_)) => {}
    }
    found
}

#[cfg(test)]
mod tests;

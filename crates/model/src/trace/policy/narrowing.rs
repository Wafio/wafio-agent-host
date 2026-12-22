//! Whether a policy picks out some processes. A kill that does not needs the operator's confirmation, or it ends every
//! process that emits the event.

use super::EnforcementPolicy;
use crate::trace::Action;

/// A shorter term narrows nothing worth a kill without confirmation: `nc`, `sh`, `/`.
pub(super) const MIN_TERM_CHARS: usize = 3;

/// Directories that nearly every program or file path runs through.
const SYSTEM_DIRECTORIES: [&str; 15] = [
    "bin", "etc", "home", "lib", "lib32", "lib64", "libexec", "libx32", "local", "opt", "sbin",
    "share", "tmp", "usr", "var",
];

/// The terms of a comma-separated criterion, trimmed and in lower case.
pub fn match_terms(list: &str) -> Vec<String> {
    list.split(',')
        .map(|term| term.to_lowercase().trim().to_owned())
        .filter(|term| !term.is_empty())
        .collect()
}

impl EnforcementPolicy {
    /// Whether a `match_` field selects some processes instead of nearly all of them.
    pub fn narrows(&self) -> bool {
        // Each field here must be compared by the matcher, or a kill that looks narrow hits the whole host.
        every_term(&self.match_comm, long_enough)
            || every_term(&self.match_filename, path_narrows)
            // UID 0 is every root daemon.
            || self.match_uid.is_some_and(|uid| uid != 0)
            || !self.match_dest_port.trim().is_empty()
            || !self.match_dest_ip.trim().is_empty()
    }

    /// Turns a kill that hits nearly every process, and that nobody confirmed, into an alert. `true` when it did.
    pub fn downgrade_unacknowledged_kill(&mut self) -> bool {
        // Refusing instead would drop every policy of a control plane that does not send `kill_acknowledged`.
        let broad =
            self.parsed_action() == Action::Kill && !self.kill_acknowledged && !self.narrows();
        if broad {
            self.action = Action::Alert.name().into();
        }
        broad
    }
}

/// Terms are alternatives, so one broad term broadens the whole criterion.
fn every_term(list: &str, narrows: fn(&str) -> bool) -> bool {
    let terms = match_terms(list);
    !terms.is_empty() && terms.iter().all(|term| narrows(term))
}

fn long_enough(term: &str) -> bool {
    term.chars().count() >= MIN_TERM_CHARS
}

/// A top-level directory (`/usr/`, `/bin`, `tmp/`) and a path of system directories only (`/usr/local/`) are broad.
fn path_narrows(term: &str) -> bool {
    let mut segments = term.split('/').filter(|segment| !segment.is_empty());
    let one_directory = term.contains('/') && segments.clone().nth(1).is_none();
    long_enough(term)
        && !one_directory
        && segments.any(|segment| !SYSTEM_DIRECTORIES.contains(&segment))
}

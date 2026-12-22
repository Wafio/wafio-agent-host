//! What the protection covers on this host, for the log at the start.

#![allow(
    unused_variables,
    dead_code,
    reason = "stub: remove with the first real body"
)]

use std::fmt;

/// Its text starts with `protected-process self-check:`, which operators search for.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SelfCheck {
    /// The loaded object has the set, so the kernel's own kills honour it too.
    pub kernel_set: bool,
    pub kernel_entries: usize,
    /// Processes the last scan matched.
    pub matched: usize,
    pub scan_error: Option<String>,
    /// Shells and interpreters in the set: protecting one protects whatever it runs.
    pub risky: Vec<String>,
    /// /proc hides the identity of root daemons: only init and the agent are protected.
    pub proc_denied: bool,
    /// Files another account can write, so their processes are not protected.
    pub untrusted: Vec<String>,
    /// Paths bound to a unit on a host that does not tell the unit of a process.
    pub unit_unavailable: Vec<String>,
}

impl SelfCheck {
    /// One line for each cause that leaves a process without protection.
    pub fn warnings(&self) -> Vec<String> {
        todo!()
    }
}

impl fmt::Display for SelfCheck {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        todo!()
    }
}

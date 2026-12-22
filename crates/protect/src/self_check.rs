//! What the protection covers on this host, for the log at the start.

use std::fmt;

/// The name of the kernel map, as `bpftool` shows it.
const MAP: &str = "trace_protected_tgids";

const UNIT_HINT: &str = "the agent runs in a cgroup namespace of its own and PID 1's root shows no readable \
                         system.slice: run it in the host cgroup namespace";
const UNTRUSTED_HINT: &str = "make root the owner and remove group and other write";
/// The file the process runs is gone from disk, so no chown or chmod reaches it.
const UNTRUSTED_DELETED_HINT: &str = "find out how a file that an account other than root could write ran at this \
                                      path, fix its directory and restart the process";
const PROC_DENIED_HINT: &str = "grant CAP_SYS_PTRACE (AmbientCapabilities and CapabilityBoundingSet): \
                                /proc/<pid>/exe of root daemons is unreadable, so only pid 1 and the agent are \
                                protected from Kill";

/// The fix for one path that an account other than root can write.
pub(crate) fn untrusted_hint(path: &str) -> &'static str {
    if path.ends_with(" (deleted)") {
        UNTRUSTED_DELETED_HINT
    } else {
        UNTRUSTED_HINT
    }
}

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
        let mut lines = Vec::new();
        if self.proc_denied {
            lines.push(format!(
                "WARNING: protected-process identity check denied: {PROC_DENIED_HINT}"
            ));
        }
        for hint in [UNTRUSTED_HINT, UNTRUSTED_DELETED_HINT] {
            let paths: Vec<&str> = self
                .untrusted
                .iter()
                .map(String::as_str)
                .filter(|path| untrusted_hint(path) == hint)
                .collect();
            if !paths.is_empty() {
                lines.push(format!(
                    "WARNING: protected processes without protection, an account other than root can write {}: {hint}",
                    paths.join(", ")
                ));
            }
        }
        if !self.unit_unavailable.is_empty() {
            lines.push(format!(
                "WARNING: protected-process unit check unavailable, not protected: {}: {UNIT_HINT}",
                self.unit_unavailable.join(", ")
            ));
        }
        lines
    }
}

impl fmt::Display for SelfCheck {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("protected-process self-check:")?;
        if self.kernel_set {
            write!(
                f,
                " kernel_set=present map={MAP} value=start_ticks protected_tgids={}",
                self.kernel_entries
            )?;
        } else {
            write!(f, " kernel_set=absent map={MAP} protected_tgids=0")?;
        }
        let guard = if self.proc_denied {
            "degraded proc_access=denied"
        } else {
            "on"
        };
        write!(
            f,
            " matched_processes={} userspace_guard={guard}",
            self.matched
        )?;
        if self.matched > self.kernel_entries && self.kernel_set && self.scan_error.is_none() {
            write!(f, " kernel_missing={}", self.matched - self.kernel_entries)?;
        }
        if let Some(error) = &self.scan_error {
            write!(f, " scan_error={error:?}")?;
        }
        if !self.risky.is_empty() {
            write!(f, " warning=risky_protected:{}", self.risky.join(","))?;
        }
        if !self.untrusted.is_empty() {
            write!(f, " untrusted_owner={}", self.untrusted.join(","))?;
        }
        if !self.unit_unavailable.is_empty() {
            write!(f, " unit_check=unavailable hint={UNIT_HINT:?}")?;
        }
        if !self.kernel_set {
            f.write_str(
                " note=\"trace object predates the protected set; kernel kill paths skip only pid<=1 and the agent\"",
            )?;
        }
        if self.proc_denied {
            write!(f, " hint={PROC_DENIED_HINT:?}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;

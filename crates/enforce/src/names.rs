//! Derives the names the kernel must never shed, and the hashes of the file names of kill policies.

use std::collections::BTreeSet;

use wafio_host_bpf::abi::{FNV64_OFFSET, FNV64_PRIME};
use wafio_host_model::trace::{
    Action, EnforcementPolicy, KEEP_DIRECTORY, KEEP_NAME, KeepNames, Severity, match_terms,
};

/// Files and directories the agent rates higher than the kernel does, once it has cleaned and resolved a path: the
/// full path, the component the kernel sees, and the highest level the agent gives it.
const RAISED_BY_THE_AGENT: [(&str, &str, Severity); 8] = [
    ("/etc/shadow", "shadow", Severity::High),
    ("/etc/passwd", "passwd", Severity::High),
    ("/etc/sudoers", "sudoers", Severity::High),
    ("/etc/sudoers.d/", "sudoers.d", Severity::High),
    ("/etc/gshadow", "gshadow", Severity::Medium),
    ("/etc/master.passwd", "master.passwd", Severity::Medium),
    ("/proc/", "proc", Severity::Medium),
    ("/sys/", "sys", Severity::Medium),
];

/// FNV-1a of a path component with ASCII letters in lower case, as the trace object computes it.
pub(crate) fn name_hash(name: &str) -> u64 {
    name.bytes().fold(FNV64_OFFSET, |hash, byte| {
        (hash ^ u64::from(byte.to_ascii_lowercase())).wrapping_mul(FNV64_PRIME)
    })
}

/// The last component of a term, in lower case; `None` when there is none to look for.
fn final_component(term: &str) -> Option<String> {
    let term = term.to_lowercase();
    let name = term.trim().trim_end_matches('/').rsplit('/').next()?;
    (!matches!(name, "" | "." | "..")).then(|| name.to_owned())
}

/// Whether the policy watches files that an `openat` can name.
fn watches_opens(policy: &EnforcementPolicy) -> bool {
    let kinds = &policy.event_types;
    policy.enabled
        && policy.match_dest_ip.trim().is_empty()
        && (kinds.is_empty()
            || kinds
                .iter()
                .any(|k| k.trim().eq_ignore_ascii_case("openat")))
}

/// The built-in names, and those of the policies that act on a file.
pub(crate) fn keep_names<'a>(policies: impl Iterator<Item = &'a EnforcementPolicy>) -> KeepNames {
    let mut names = KeepNames::builtin();
    let acting = policies.filter(|p| watches_opens(p) && p.parsed_action() != Action::Monitor);
    for term in acting.flat_map(|p| p.match_filename.split(',').map(str::trim)) {
        // A broad term such as `/usr/` would keep nearly every path.
        let alone = EnforcementPolicy {
            match_filename: term.to_owned(),
            ..EnforcementPolicy::default()
        };
        if let Some(name) = final_component(term).filter(|_| alone.narrows()) {
            let bits = if term.ends_with('/') {
                KEEP_DIRECTORY
            } else {
                KEEP_NAME
            };
            names.insert(&name, bits);
        }
    }
    names
}

/// File names that send an `openat` to the ring of kill candidates, whatever level the kernel gives it. At `Info`
/// every open goes there by its kind alone.
pub(crate) fn open_names<'a>(
    policies: impl Iterator<Item = &'a EnforcementPolicy>,
) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    let killing = policies.filter(|p| watches_opens(p) && p.parsed_action() == Action::Kill);
    for policy in killing {
        let level = policy.parsed_min_severity();
        if level == Severity::Info {
            continue;
        }
        names.extend(policy.match_filename.split(',').filter_map(final_component));
        let terms = match_terms(&policy.match_filename);
        let raised = RAISED_BY_THE_AGENT.iter().filter(|(path, _, highest)| {
            *highest >= level
                && (policy.match_filename.is_empty()
                    || terms.iter().any(|term| path.contains(term.as_str())))
        });
        names.extend(raised.map(|(_, name, _)| (*name).to_owned()));
    }
    names
}

#[cfg(test)]
mod tests;

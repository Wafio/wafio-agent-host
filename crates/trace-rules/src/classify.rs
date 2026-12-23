//! The severity of an event in its context, before the detection rules.

use std::borrow::Cow;

use wafio_host_model::trace::{Action, Severity, TraceEvent};

use crate::{
    credential_clients::reads_own_credential,
    file_tiers::{Tier, is_public_identity},
    paths,
    process_groups::ProcessGroup,
};

/// `O_WRONLY`, `O_RDWR`, `O_CREAT`, `O_TRUNC`.
const WRITE_FLAGS: u32 = 3 | 0o100 | 0o1000;
/// `O_DIRECTORY` on `x86_64`: a listing reads no file.
const DIRECTORY_FLAG: u32 = 0o200_000;
const ENOENT: i64 = 2;
const ENOTDIR: i64 = 20;

/// The fields of an event that classification may replace. The rules read these instead of the event's own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Classification<'a> {
    pub severity: Severity,
    /// Absolute paths are clean; empty for the kinds that carry none.
    pub filename: Cow<'a, str>,
    pub args: Cow<'a, str>,
    pub description: Cow<'a, str>,
}

pub fn classify(event: &TraceEvent) -> Classification<'_> {
    let assessment = assess(event);
    let description = assessment.description(event);
    Classification {
        severity: assessment.severity,
        filename: assessment.filename,
        args: assessment.args,
        description,
    }
}

/// A [`Classification`] with the description still to be written, which the verdicts do not need.
pub(crate) struct Assessment<'a> {
    pub(crate) severity: Severity,
    pub(crate) filename: Cow<'a, str>,
    pub(crate) args: Cow<'a, str>,
    note: Note,
}

/// What classification has to say about an event, for its description.
#[derive(Clone, Copy)]
enum Note {
    Nothing,
    PublicIdentityRead,
    /// The program is expected to open this file.
    Expected(ProcessGroup),
    Lowered(ProcessGroup, Tier),
    CredentialClient(ProcessGroup),
    Escalated(ProcessGroup),
}

pub(crate) fn assess(event: &TraceEvent) -> Assessment<'_> {
    let filename = paths::stored_filename(event);
    // An event the kernel acted on keeps the severity it was acted on with.
    let (severity, note) = if event.action == Action::Monitor {
        in_context(event, &filename)
    } else {
        (event.severity, Note::Nothing)
    };
    Assessment {
        severity,
        filename,
        args: paths::stored_args(event),
        note,
    }
}

/// The severity of an open, judged by the file and the program that opened it.
fn in_context(event: &TraceEvent, filename: &str) -> (Severity, Note) {
    let unchanged = (event.severity, Note::Nothing);
    if event.name != "openat" || filename.is_empty() {
        return unchanged;
    }
    let writes = event.flags & WRITE_FLAGS != 0;
    if !writes && is_public_identity(filename) {
        return (Severity::Info, Note::PublicIdentityRead);
    }
    let tier = Tier::of(filename);
    if tier == Tier::Normal || (!writes && event.flags & DIRECTORY_FLAG != 0) {
        return unchanged;
    }
    let group = ProcessGroup::of(&event.comm);
    let result = event.return_value;
    if tier == Tier::Credential
        && !writes
        && (result >= 0 || result == -ENOENT || result == -ENOTDIR)
        && reads_own_credential(filename, event.uid, &event.comm)
    {
        return (Severity::Medium, Note::CredentialClient(group));
    }

    let mut expected = group.expected_severity(tier, writes, event.uid);
    if tier == Tier::Credential || (writes && tier >= Tier::Authentication) {
        expected = expected.max(Severity::High);
    }
    if expected < event.severity && !writes && tier < Tier::Credential {
        let note = if expected == Severity::Info {
            Note::Expected(group)
        } else {
            Note::Lowered(group, tier)
        };
        (expected, note)
    } else if expected > event.severity && tier >= Tier::Authentication {
        (expected, Note::Escalated(group))
    } else {
        unchanged
    }
}

impl Assessment<'_> {
    /// The description of the classified event.
    fn description<'e>(&self, event: &'e TraceEvent) -> Cow<'e, str> {
        let filename = &self.filename;
        let who = |group: ProcessGroup| {
            if event.comm.is_empty() {
                group.name().to_owned()
            } else {
                format!("{} ({})", event.comm, group.name())
            }
        };
        let verb = if event.return_value < 0 {
            "failed to open"
        } else {
            "accessing"
        };
        match self.note {
            Note::Nothing => own_description(event),
            Note::PublicIdentityRead => {
                Cow::Owned(format!("{} [public-identity-read]", own_description(event)))
            }
            Note::Expected(group) => Cow::Owned(format!(
                "[fp-suppressed] {} {verb} {filename} (expected behavior)",
                who(group)
            )),
            Note::Lowered(group, tier) => Cow::Owned(format!(
                "[fp-adjusted] {} {verb} tier-{} file {filename}",
                who(group),
                tier.name()
            )),
            Note::CredentialClient(group) => Cow::Owned(format!(
                "[fp-adjusted] {} accessing tier-credential file {filename} \
                 [credential-client,unverified-identity,expected]",
                who(group)
            )),
            Note::Escalated(group) => {
                Cow::Owned(format!("[escalated] {} {verb} {filename}", who(group)))
            }
        }
    }
}

/// The event's own description, which says when its path could not be resolved.
fn own_description(event: &TraceEvent) -> Cow<'_, str> {
    const UNRESOLVED: &str = "[path-unresolved]";
    if event.path_unresolved
        && paths::names_a_file(event.name)
        && !event.description.contains(UNRESOLVED)
    {
        Cow::Owned(format!("{} {UNRESOLVED}", event.description))
    } else {
        Cow::Borrowed(&event.description)
    }
}

#[cfg(test)]
mod tests;

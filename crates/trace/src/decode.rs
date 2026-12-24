//! Turns a ring record into an event, its marks and what stored policies see of it.
//!
//! An IPv4 address is always reported, `0.0.0.0` too; an all-zero IPv6 address is left out, and a mapped one becomes
//! IPv4. An unknown severity counts as info and an unknown action as monitor.

use std::{
    io::Write,
    mem::{offset_of, size_of},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use thiserror::Error;
use wafio_host_bpf::abi::{
    CALL_SYMLINK, EVENT_CALL_SHIFT, EVENT_DIRECTORY, EVENT_DIRFDS, EVENT_OPEN_RESULT,
    EVENT_PATH_CUT, EVENT_PATH_LATE, PROC_PROTECTED, WafioEvent,
};
use wafio_host_model::{
    Timestamp,
    trace::{
        Action, ActivityOutcome, EventKind, Observed, Severity, SignalOutcome, StandardView,
        TraceEvent, event_kind,
    },
};

use crate::{
    describe::describe,
    paths::{self, Dirfds, Origin, ProcDirs},
    text,
};

mod marks;
#[cfg(test)]
mod tests;

/// A record of an older object ends before `proc_flags` and `aux`.
const SHORTEST: usize = offset_of!(WafioEvent, proc_flags);
const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;

#[derive(Debug, PartialEq, Eq, Error)]
#[error("trace event too short: {length} < {SHORTEST}")]
pub(crate) struct TooShort {
    length: usize,
}

pub(crate) struct Decoder {
    /// Wall clock minus monotonic clock: what turns a kernel time into a date.
    boot_offset_ns: i64,
    /// Starts every event id, so ids of two boots differ.
    id_prefix: Box<str>,
    dirs: Box<dyn ProcDirs>,
}

impl Decoder {
    pub(crate) fn new(boot_offset_ns: i64, id_prefix: Box<str>, dirs: Box<dyn ProcDirs>) -> Self {
        Self {
            boot_offset_ns,
            id_prefix,
            dirs,
        }
    }

    pub(crate) fn decode(&self, record: &[u8]) -> Result<Observed, TooShort> {
        let short = TooShort {
            length: record.len(),
        };
        let raw = WafioEvent::from_record(record).ok_or(short)?;
        // The tail of a short record is not the kernel's.
        let (flags, aux) = if record.len() >= size_of::<WafioEvent>() {
            (raw.proc_flags, raw.aux)
        } else {
            (0, 0)
        };
        let reached = marks::reached_file(record);
        let mut event = self.event(&raw, flags, aux, false);
        marks::note_reached(&mut event, reached);
        Ok(Observed {
            marks: marks::of(&raw, flags, reached),
            standard: self.standard_view(&raw, flags, aux, &event),
            event,
        })
    }

    /// The event of a record with these marks. `lost_path` takes the filename as never read.
    fn event(&self, raw: &WafioEvent, flags: u32, aux: u32, lost_path: bool) -> TraceEvent {
        let mut event = self.fields(raw, flags, lost_path);
        marks::take_path(&mut event, raw, flags, aux, &*self.dirs);
        event.exe_verified = flags & PROC_PROTECTED != 0;
        event.activity_outcome = activity(&event, flags);
        signal(&mut event, raw);
        event.description = describe(&event);
        marks::describe(&mut event, raw, flags);
        let marked = flags & EVENT_DIRFDS != 0;
        let origin = Origin {
            dirfds: Dirfds::of(event.kind, event.detail, aux, marked),
            recorded: marks::recorded_dir(raw, flags),
            recorded_for_both: raw.detail == aux,
            symlink: flags >> EVENT_CALL_SHIFT == CALL_SYMLINK,
        };
        paths::resolve(&mut event, &origin, &*self.dirs);
        event
    }

    /// Stored policies and kill chains match what they matched when they were written: not a call their event type did
    /// not stand for then, and a path as it read then.
    fn standard_view(
        &self,
        raw: &WafioEvent,
        flags: u32,
        aux: u32,
        event: &TraceEvent,
    ) -> StandardView {
        if flags >> EVENT_CALL_SHIFT != 0 {
            return StandardView::Hidden;
        }
        let late = flags & EVENT_PATH_LATE != 0 && raw.event_type != EventKind::OPENAT;
        // Its descriptor was not recorded then, and a relative name started from the working directory.
        let chown = raw.event_type == EventKind::CHOWN
            && flags & EVENT_DIRFDS != 0
            && raw.filename[0] != b'/'
            && aux != paths::AT_FDCWD;
        if !late && !chown && flags & EVENT_PATH_CUT == 0 {
            return StandardView::Same;
        }
        let mut then = flags & !(EVENT_PATH_CUT | EVENT_DIRECTORY);
        if chown {
            then &= !EVENT_DIRFDS;
        }
        let then = self.event(raw, then, aux, late);
        StandardView::Changed(Box::new(TraceEvent {
            filename: then.filename,
            cwd: then.cwd,
            path_unresolved: then.path_unresolved,
            severity: then.severity,
            ..event.clone()
        }))
    }

    fn fields(&self, raw: &WafioEvent, flags: u32, lost_path: bool) -> TraceEvent {
        let kind = event_kind(raw.event_type);
        let wall = i64::try_from(raw.timestamp_ns).unwrap_or(i64::MAX);
        TraceEvent {
            id: self.id(raw),
            monotonic_ns: raw.timestamp_ns,
            process_start_ns: raw.process_start_ns,
            timestamp: Timestamp::from_unix_nanos(wall.saturating_add(self.boot_offset_ns)),
            cgroup_id: raw.cgroup_id,
            pid: raw.pid,
            tid: raw.tid,
            parent_pid: raw.ppid,
            uid: raw.uid,
            gid: raw.gid,
            kind: raw.event_type,
            name: kind.map_or("", |kind| kind.name),
            category: kind.map(|kind| kind.category).unwrap_or_default(),
            severity: Severity::from_number(raw.severity).unwrap_or_default(),
            comm: text::c_string(&raw.comm),
            // Older objects leave the path of an earlier event in one that writes none.
            filename: if writes_filename(raw.event_type) && !lost_path {
                text::c_string(&raw.filename)
            } else {
                Box::default()
            },
            args: marks::args(raw, flags),
            flags: raw.flags,
            return_value: raw.ret_val,
            detail: raw.detail,
            port: raw.port,
            address_family: raw.addr_family,
            address: address(raw.addr_family, raw.addr),
            action: Action::from_number(raw.action).unwrap_or_default(),
            policy_id: raw.policy_id,
            parent_comm: text::c_string(&raw.parent_comm),
            grandparent_comm: text::c_string(&raw.grandparent_comm),
            ..TraceEvent::default()
        }
    }

    /// `<prefix>:<monotonic ns>:<tid>:<kind>`
    fn id(&self, raw: &WafioEvent) -> Box<str> {
        let parts = format_args!(
            "{}:{}:{}:{}",
            self.id_prefix, raw.timestamp_ns, raw.tid, raw.event_type
        );
        // Built on the stack so that an event costs one allocation. A boot id and three numbers fit.
        let mut buffer = [0; 96];
        let mut rest = &mut buffer[..];
        let written = rest.write_fmt(parts);
        let free = rest.len();
        let fitted = written
            .ok()
            .and_then(|()| buffer.get(..buffer.len() - free));
        match fitted.and_then(|id| str::from_utf8(id).ok()) {
            Some(id) => id.into(),
            None => parts.to_string().into(),
        }
    }
}

/// The kinds whose hook writes the filename: a path, the program, a child's name or a mount device.
pub(crate) fn writes_filename(kind: u32) -> bool {
    matches!(
        kind,
        EventKind::EXECVE
            | EventKind::EXECVEAT
            | EventKind::CLONE
            | EventKind::OPENAT
            | EventKind::UNLINK
            | EventKind::RENAME
            | EventKind::CHMOD
            | EventKind::CHOWN
            | EventKind::MOUNT
            | EventKind::UMOUNT
            | EventKind::MEMFD_CREATE
    )
}

fn address(family: u16, raw: [u8; 16]) -> Option<IpAddr> {
    match family {
        AF_INET => {
            let [a, b, c, d, ..] = raw;
            Some(Ipv4Addr::new(a, b, c, d).into())
        }
        AF_INET6 => {
            let address = Ipv6Addr::from(raw);
            (!address.is_unspecified()).then(|| address.to_canonical())
        }
        _ => None,
    }
}

/// Only an exit probe knows whether the call worked.
fn activity(event: &TraceEvent, proc_flags: u32) -> ActivityOutcome {
    let known = match event.kind {
        EventKind::EXEC_EXIT | EventKind::CONNECT_EXIT => true,
        EventKind::OPENAT => proc_flags & EVENT_OPEN_RESULT != 0,
        _ => false,
    };
    match known {
        false => ActivityOutcome::Attempt,
        true if event.return_value < 0 => ActivityOutcome::Failure,
        true => ActivityOutcome::Success,
    }
}

/// What the kernel says of its own kill.
fn signal(event: &mut TraceEvent, raw: &WafioEvent) {
    if event.action != Action::Kill {
        return;
    }
    event.signal_outcome = Some(match (raw.signal_attempted, raw.signal_result) {
        (0, _) => SignalOutcome::Unknown,
        (_, 0) => SignalOutcome::Accepted,
        (_, error) => {
            event.signal_error = error;
            SignalOutcome::Failed
        }
    });
}

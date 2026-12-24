//! What the marks of a ring record say besides its fields: a path that did not fit, the directory read during the call,
//! the file behind the record, and a call its kind does not name.

use wafio_host_bpf::abi::{
    CALL_ABI32, CALL_ACCEPT, CALL_CHOWN, CALL_CONNECTED, CALL_DUP2, CALL_FASTOPEN, CALL_FCHMOD,
    CALL_FCHOWN, CALL_IA32, CALL_LCHOWN, CALL_LINK, CALL_MMAP, CALL_MOVE_MOUNT, CALL_OPENED,
    CALL_PIDFD, CALL_PKEY_MPROTECT, CALL_SENDMSG, CALL_SETREGID, CALL_SETRESGID, CALL_SETRESUID,
    CALL_SETREUID, CALL_SIGQUEUE, CALL_SYMLINK, CALL_TGKILL, CALL_TKILL, CALL_UNASKED, CALL_URING,
    DIRECTORY_NAME, DIRECTORY_SECOND_HALF, EVENT_ARGS_CUT, EVENT_ARGS_UNREADABLE, EVENT_CALL_SHIFT,
    EVENT_DIRECTORY, EVENT_NAMELESS, EVENT_NO_HOST_RIGHT, EVENT_OPEN_RESULT, EVENT_PATH_CUT,
    EVENT_PATH_LATE, PATH_TAIL, PATH_TAIL_OFFSET, TraceHeld, WafioEvent,
};
use wafio_host_model::trace::{EventKind, EventMarks, TraceEvent};

use crate::{
    paths::{self, ProcDirs},
    text,
};

/// Set in the number of a system call of the x32 table.
const X32_CALL: u32 = 0x4000_0000;
/// Of the path behind a record.
const FILE_ROOM: usize = size_of::<TraceHeld>() - size_of::<WafioEvent>();

/// The `args` of the event. The marks say which part of the region holds them.
pub(super) fn args(raw: &WafioEvent, flags: u32) -> Box<str> {
    let exec = matches!(raw.event_type, EventKind::EXECVE | EventKind::EXECVEAT);
    match raw.event_type {
        // The directory of the new name sits further on.
        EventKind::RENAME => text::c_string(&raw.args),
        EventKind::OPENAT | EventKind::UNLINK | EventKind::CHMOD | EventKind::CHOWN => {
            Box::default()
        }
        EventKind::MPROTECT => {
            let (address, length) = (le_u64(&raw.args, 0), le_u64(&raw.args, 8));
            format!("{length} bytes at {address:#x}").into()
        }
        _ if exec && flags & EVENT_PATH_CUT != 0 => text::joined(&raw.args[..PATH_TAIL_OFFSET]),
        _ if exec && flags & EVENT_DIRECTORY != 0 => {
            text::joined(&raw.args[..DIRECTORY_SECOND_HALF * DIRECTORY_NAME])
        }
        _ => text::joined(&raw.args),
    }
}

fn le_u64(bytes: &[u8], at: usize) -> u64 {
    let field = bytes.get(at..).and_then(<[u8]>::first_chunk);
    field.copied().map_or(0, u64::from_le_bytes)
}

/// The length of a cut path as the kernel wrote it, 0 when it does not know it.
fn path_length(raw: &WafioEvent) -> usize {
    let field = raw
        .args
        .get(PATH_TAIL_OFFSET..)
        .and_then(<[u8]>::first_chunk);
    let length = field.copied().map_or(0, u32::from_le_bytes);
    usize::try_from(length).unwrap_or(usize::MAX)
}

/// A path longer than `filename`, from its start there and its end in `args`, and whether it is whole.
fn long_path(raw: &WafioEvent) -> (Box<str>, bool) {
    let head = text::until_nul(&raw.filename);
    let length = path_length(raw);
    if length == 0 {
        return (text::lossy(head).into(), false);
    }
    let tail = text::until_nul(&raw.args[PATH_TAIL_OFFSET + 8..][..PATH_TAIL]);
    let missing = length.saturating_sub(head.len());
    let (path, whole) = match tail.len().checked_sub(missing) {
        Some(shared) => (
            [head, tail.get(shared..).unwrap_or_default()].concat(),
            true,
        ),
        None => ([head, b"/[...]/", tail].concat(), false),
    };
    (text::lossy(&path).into(), whole)
}

/// The directory the kernel read during the call. A rename and an exec keep it in the second half of `args`.
pub(super) fn recorded_dir(raw: &WafioEvent, flags: u32) -> Option<String> {
    if flags & EVENT_DIRECTORY == 0 {
        return None;
    }
    let shares = matches!(
        raw.event_type,
        EventKind::RENAME | EventKind::EXECVE | EventKind::EXECVEAT
    );
    let first = if shares {
        DIRECTORY_SECOND_HALF * DIRECTORY_NAME
    } else {
        0
    };
    let mut dir = String::new();
    // The deepest name comes first, and a mount point leaves its slot empty.
    for slot in raw.args[first..].chunks(DIRECTORY_NAME).rev() {
        let name = text::until_nul(slot);
        if !name.is_empty() {
            dir.push('/');
            dir.push_str(&text::lossy(name));
        }
    }
    if dir.is_empty() {
        dir.push('/');
    }
    Some(dir)
}

/// Puts a long path together, and names the file of a call that has only a descriptor.
pub(super) fn take_path(
    event: &mut TraceEvent,
    raw: &WafioEvent,
    flags: u32,
    aux: u32,
    dirs: &dyn ProcDirs,
) {
    if flags & EVENT_PATH_CUT != 0 {
        let (path, whole) = long_path(raw);
        event.filename = path;
        event.path_unresolved = !whole;
    }
    let descriptor = match (raw.event_type, flags >> EVENT_CALL_SHIFT) {
        (EventKind::CHMOD, CALL_FCHMOD) => raw.detail,
        (EventKind::CHOWN, CALL_FCHOWN) => aux,
        _ => return,
    };
    // The recorded directory is the path of the file here. `/proc` answers for one too deep to record.
    let path =
        recorded_dir(raw, flags).or_else(|| paths::directory(dirs.fd(event.pid, descriptor)));
    event.path_unresolved = path.is_none();
    event.filename = path.unwrap_or_default().into();
}

/// The name of a call that stands for another kind.
fn call_name(call: u32) -> Option<&'static str> {
    Some(match call {
        CALL_SETREUID => "setreuid",
        CALL_SETRESUID => "setresuid",
        CALL_SETREGID => "setregid",
        CALL_SETRESGID => "setresgid",
        CALL_DUP2 => "dup2",
        CALL_MMAP => "mmap",
        CALL_PKEY_MPROTECT => "pkey_mprotect",
        CALL_MOVE_MOUNT => "move_mount",
        CALL_CHOWN => "chown",
        CALL_LCHOWN => "lchown",
        CALL_FCHOWN => "fchown",
        CALL_FCHMOD => "fchmod",
        CALL_TGKILL => "tgkill",
        CALL_TKILL => "tkill, a thread ID",
        CALL_SIGQUEUE => "rt_sigqueueinfo",
        CALL_PIDFD => "pidfd_send_signal",
        CALL_SENDMSG => "sendmsg",
        CALL_ACCEPT => "accept",
        CALL_LINK => "link",
        CALL_SYMLINK => "symlink",
        CALL_FASTOPEN => "send with MSG_FASTOPEN",
        CALL_ABI32 | CALL_IA32 => "32-bit call",
        CALL_OPENED => "seen when the kernel opened the file",
        CALL_CONNECTED => "seen when the kernel connected",
        CALL_UNASKED => "opened by the kernel, no call named the file",
        CALL_URING => "io_uring",
        _ => return None,
    })
}

/// Adds to the description what the marks say, for an event whose paths are still as the record has them.
pub(super) fn describe(event: &mut TraceEvent, raw: &WafioEvent, flags: u32) {
    say_call(event, flags >> EVENT_CALL_SHIFT);
    let mut add = |note: &str| event.description.to_mut().push_str(note);
    if flags & EVENT_ARGS_UNREADABLE != 0 {
        event.args_unreadable = true;
        add(match raw.event_type {
            EventKind::OPENAT => " [open_how unreadable: treated as read-write]",
            EventKind::CONNECT | EventKind::BIND | EventKind::SENDTO => " [address unreadable]",
            _ => " [arguments unreadable]",
        });
    }
    if flags & EVENT_PATH_LATE != 0 {
        if event.filename.is_empty() {
            event.args_unreadable |= raw.event_type != EventKind::OPENAT;
            add(" [path unreadable]");
        } else {
            add(" [path read at exit]");
        }
    }
    if flags & EVENT_PATH_CUT != 0 && event.path_unresolved {
        match path_length(raw) {
            0 => add(" [the end of the path is missing]"),
            length => add(&format!(" [path of {length} bytes, the middle is missing]")),
        }
    }
    if flags & EVENT_ARGS_CUT != 0 {
        add(" [new path cut]");
    }
    if flags & EVENT_NAMELESS != 0 {
        add(" [the path of the file is not known]");
    }
}

fn say_call(event: &mut TraceEvent, call: u32) {
    let (file, args, detail, flags) = (&event.filename, &event.args, event.detail, event.flags);
    let said = match call {
        0 => return,
        CALL_ABI32 => {
            let abi = if flags & X32_CALL != 0 {
                "an x32"
            } else {
                "a 32-bit"
            };
            let number = flags & !X32_CALL;
            format!("Process made {abi} system call (number {number}), the first since it started")
        }
        CALL_LINK => format!("Linked: {file} as {args}"),
        CALL_SYMLINK => format!("Symlink: {args} leads to {file}"),
        CALL_PIDFD => format!("Sent signal {detail} through pidfd {flags}"),
        _ => {
            if let Some(name) = call_name(call) {
                let description = event.description.to_mut();
                description.extend([" [", name, "]"]);
            }
            return;
        }
    };
    event.description = said.into();
}

/// The path of the file an open reached, which follows the event in its record where it is not the one in `filename`.
pub(super) fn reached_file(record: &[u8]) -> &[u8] {
    let behind = record.get(size_of::<WafioEvent>()..).unwrap_or_default();
    text::until_nul(behind.get(..FILE_ROOM).unwrap_or(behind))
}

/// Says which file was reached when the event names another, once its paths are resolved.
pub(super) fn note_reached(event: &mut TraceEvent, file: &[u8]) {
    if file.is_empty() {
        return;
    }
    let text = text::lossy(file);
    // The kernel keeps the start of a path that did not fit, which can end inside a character.
    let cut = file.len() == FILE_ROOM - 1;
    let start = text.trim_end_matches(char::REPLACEMENT_CHARACTER);
    if *event.filename == *text || (cut && event.filename.starts_with(start)) {
        return;
    }
    let description = event.description.to_mut();
    description.extend([" [reached ", &text, "]"]);
}

pub(super) fn of(raw: &WafioEvent, flags: u32, reached: &[u8]) -> EventMarks {
    let has = |mark: u32| flags & mark != 0;
    // An open with a result keeps the time it returned where other events keep an address.
    let returned = raw.event_type == EventKind::OPENAT && has(EVENT_OPEN_RESULT);
    EventMarks {
        call: flags >> EVENT_CALL_SHIFT,
        directory: has(EVENT_DIRECTORY),
        args_cut: has(EVENT_ARGS_CUT),
        nameless: has(EVENT_NAMELESS),
        no_host_right: has(EVENT_NO_HOST_RIGHT),
        reached: text::lossy(reached).into(),
        returned_ns: if returned { le_u64(&raw.addr, 0) } else { 0 },
    }
}

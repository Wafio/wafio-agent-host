//! The description of an event, as the operator reads it.

use std::{
    borrow::Cow,
    fmt::{self, Write},
};

use wafio_host_model::trace::{ActivityOutcome, EventKind, TraceEvent, event_kind};

use crate::errno;

const O_ACCMODE: u32 = 3;
/// `socket(2)`: the type is the low byte, above it sit the flags.
const SOCKET_TYPE: u32 = 0xff;
const SOCK_RAW: u32 = 3;
const IPPROTO_ESP: u32 = 50;

/// Built from the fields as the kernel reported them, before the paths are resolved.
pub(crate) fn describe(event: &TraceEvent) -> Cow<'static, str> {
    let e = event;
    let (file, args, detail, flags) = (&e.filename, &e.args, e.detail, e.flags);
    let text = match e.kind {
        EventKind::EXECVE | EventKind::EXECVEAT if args.is_empty() => {
            exact(format_args!("Executed: {file}"))
        }
        EventKind::EXECVE | EventKind::EXECVEAT => exact(format_args!("Executed: {file} {args}")),
        EventKind::OPENAT => open(e),
        EventKind::CONNECT => match e.address.filter(|_| e.port > 0) {
            Some(address) => {
                let protocol = if e.port == 53 { "DNS" } else { "TCP" };
                exact(format_args!("{protocol} connect to {address}:{}", e.port))
            }
            None => return "Outbound connection".into(),
        },
        EventKind::ACCEPT => exact(format_args!("Accepted connection on fd {detail}")),
        EventKind::CLONE => exact(format_args!("Forked child PID {detail}")),
        EventKind::EXIT => exact(format_args!("Process exited (code={})", e.return_value)),
        EventKind::KILL => exact(format_args!("Sent signal {detail} to PID {flags}")),
        EventKind::UNLINK => exact(format_args!("Deleted: {file}")),
        EventKind::RENAME => exact(format_args!("Renamed: {file} \u{2192} {args}")),
        EventKind::CHMOD => exact(format_args!("Changed permissions of {file} to {flags:04o}")),
        EventKind::CHOWN => exact(format_args!("Changed owner of {file} to uid={detail}")),
        EventKind::SETUID => exact(format_args!("setuid({detail}) requested")),
        EventKind::SETGID => exact(format_args!("setgid({detail}) requested")),
        EventKind::PTRACE => exact(format_args!(
            "ptrace({}) on PID {flags}",
            ptrace_request(detail)
        )),
        EventKind::MOUNT => exact(format_args!("Mounted {file} on {args}")),
        EventKind::UMOUNT => exact(format_args!("Unmounted {file}")),
        EventKind::FINIT_MODULE | EventKind::INIT_MODULE => exact(format_args!(
            "Kernel module loaded (fd={detail}, params={args})"
        )),
        EventKind::MPROTECT => mprotect(flags),
        EventKind::BIND => match e.address.filter(|_| e.port > 0) {
            Some(address) => exact(format_args!("Bound to {address}:{}", e.port)),
            None => exact(format_args!("Bound port {}", e.port)),
        },
        EventKind::SOCKET => socket(e.address_family, detail, flags),
        EventKind::LISTEN => exact(format_args!("Listening on fd {detail} (backlog={flags})")),
        EventKind::DUP3 => exact(format_args!(
            "Duplicated fd {detail} \u{2192} {}",
            dup_target(flags)
        )),
        EventKind::PIPE2 => return "Pipe created".into(),
        EventKind::PRCTL => exact(format_args!("prctl({})", prctl_option(detail))),
        EventKind::MEMFD_CREATE => exact(format_args!("memfd_create({file}) requested")),
        kind => return event_kind(kind).map_or("", |kind| kind.description).into(),
    };
    text.into()
}

fn open(event: &TraceEvent) -> String {
    let mode = match event.flags & O_ACCMODE {
        1 => "write",
        2 => "read/write",
        _ => "read",
    };
    let file = &event.filename;
    if event.activity_outcome == ActivityOutcome::Failure {
        let failure = errno::failure(event.return_value);
        exact(format_args!("Open of {file} failed: {failure} ({mode})"))
    } else {
        exact(format_args!("Opened {file} ({mode})"))
    }
}

fn ptrace_request(request: u32) -> Cow<'static, str> {
    match request {
        0 => "PTRACE_TRACEME",
        4 => "PTRACE_POKETEXT",
        5 => "PTRACE_POKEDATA",
        16 => "PTRACE_ATTACH",
        0x4206 => "PTRACE_SEIZE",
        _ => return exact(format_args!("request={request}")).into(),
    }
    .into()
}

fn mprotect(protection: u32) -> String {
    let permissions: String = [(1, 'R'), (2, 'W'), (4, 'X')]
        .into_iter()
        .filter_map(|(bit, letter)| (protection & bit != 0).then_some(letter))
        .collect();
    if protection & 6 == 6 {
        exact(format_args!(
            "mprotect({permissions}) \u{2014} W^X violation (JIT runtimes do this; shellcode indicator otherwise)"
        ))
    } else {
        exact(format_args!(
            "mprotect({permissions}) \u{2014} memory made executable"
        ))
    }
}

fn socket(family: u16, detail: u32, protocol: u32) -> String {
    let domain: Cow<'static, str> = match family {
        1 => "AF_UNIX".into(),
        2 => "AF_INET".into(),
        10 => "AF_INET6".into(),
        16 => "AF_NETLINK".into(),
        33 => "AF_RXRPC".into(),
        other => exact(format_args!("domain={other}")).into(),
    };
    let kind = detail & SOCKET_TYPE;
    let name: Cow<'static, str> = match kind {
        1 => "SOCK_STREAM".into(),
        2 => "SOCK_DGRAM".into(),
        3 => "SOCK_RAW".into(),
        other => exact(format_args!("type={other}")).into(),
    };
    let esp = if kind == SOCK_RAW && protocol == IPPROTO_ESP {
        ", IPPROTO_ESP=50"
    } else {
        ""
    };
    exact(format_args!(
        "Socket creation requested ({domain}, {name}{esp})"
    ))
}

fn dup_target(descriptor: u32) -> Cow<'static, str> {
    match descriptor {
        0 => "stdin".into(),
        1 => "stdout".into(),
        2 => "stderr".into(),
        other => exact(format_args!("fd {other}")).into(),
    }
}

fn prctl_option(option: u32) -> Cow<'static, str> {
    match option {
        4 => "PR_SET_DUMPABLE",
        15 => "PR_SET_NAME",
        22 => "PR_SET_SECCOMP",
        24 => "PR_CAPBSET_DROP",
        38 => "PR_SET_NO_NEW_PRIVS",
        47 => "PR_CAP_AMBIENT",
        _ => return exact(format_args!("option={option}")).into(),
    }
    .into()
}

/// `format!` with the room measured first: it guesses short for a path and then allocates again.
fn exact(text: fmt::Arguments<'_>) -> String {
    let mut length = Length(0);
    // Neither a count nor a string refuses a write.
    let _ = length.write_fmt(text);
    let mut exact = String::with_capacity(length.0);
    let _ = exact.write_fmt(text);
    exact
}

struct Length(usize);

impl Write for Length {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        self.0 += text.len();
        Ok(())
    }
}

#[cfg(test)]
mod tests;

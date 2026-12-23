//! The description of an event, as the operator reads it.

use std::borrow::Cow;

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
        EventKind::EXECVE | EventKind::EXECVEAT if args.is_empty() => format!("Executed: {file}"),
        EventKind::EXECVE | EventKind::EXECVEAT => format!("Executed: {file} {args}"),
        EventKind::OPENAT => open(e),
        EventKind::CONNECT => match e.address.filter(|_| e.port > 0) {
            Some(address) => {
                let protocol = if e.port == 53 { "DNS" } else { "TCP" };
                format!("{protocol} connect to {address}:{}", e.port)
            }
            None => return "Outbound connection".into(),
        },
        EventKind::ACCEPT => format!("Accepted connection on fd {detail}"),
        EventKind::CLONE => format!("Forked child PID {detail}"),
        EventKind::EXIT => format!("Process exited (code={})", e.return_value),
        EventKind::KILL => format!("Sent signal {detail} to PID {flags}"),
        EventKind::UNLINK => format!("Deleted: {file}"),
        EventKind::RENAME => format!("Renamed: {file} \u{2192} {args}"),
        EventKind::CHMOD => format!("Changed permissions of {file} to {flags:04o}"),
        EventKind::CHOWN => format!("Changed owner of {file} to uid={detail}"),
        EventKind::SETUID => format!("setuid({detail}) requested"),
        EventKind::SETGID => format!("setgid({detail}) requested"),
        EventKind::PTRACE => format!("ptrace({}) on PID {flags}", ptrace_request(detail)),
        EventKind::MOUNT => format!("Mounted {file} on {args}"),
        EventKind::UMOUNT => format!("Unmounted {file}"),
        EventKind::FINIT_MODULE | EventKind::INIT_MODULE => {
            format!("Kernel module loaded (fd={detail}, params={args})")
        }
        EventKind::MPROTECT => mprotect(flags),
        EventKind::BIND => match e.address.filter(|_| e.port > 0) {
            Some(address) => format!("Bound to {address}:{}", e.port),
            None => format!("Bound port {}", e.port),
        },
        EventKind::SOCKET => socket(e.address_family, detail, flags),
        EventKind::LISTEN => format!("Listening on fd {detail} (backlog={flags})"),
        EventKind::DUP3 => format!("Duplicated fd {detail} \u{2192} {}", dup_target(flags)),
        EventKind::PIPE2 => return "Pipe created".into(),
        EventKind::PRCTL => format!("prctl({})", prctl_option(detail)),
        EventKind::MEMFD_CREATE => format!("memfd_create({file}) requested"),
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
        format!("Open of {file} failed: {failure} ({mode})")
    } else {
        format!("Opened {file} ({mode})")
    }
}

fn ptrace_request(request: u32) -> Cow<'static, str> {
    match request {
        0 => "PTRACE_TRACEME",
        4 => "PTRACE_POKETEXT",
        5 => "PTRACE_POKEDATA",
        16 => "PTRACE_ATTACH",
        0x4206 => "PTRACE_SEIZE",
        _ => return format!("request={request}").into(),
    }
    .into()
}

fn mprotect(protection: u32) -> String {
    let permissions: String = [(1, 'R'), (2, 'W'), (4, 'X')]
        .into_iter()
        .filter_map(|(bit, letter)| (protection & bit != 0).then_some(letter))
        .collect();
    if protection & 6 == 6 {
        format!(
            "mprotect({permissions}) \u{2014} W^X violation (JIT runtimes do this; shellcode indicator otherwise)"
        )
    } else {
        format!("mprotect({permissions}) \u{2014} memory made executable")
    }
}

fn socket(family: u16, detail: u32, protocol: u32) -> String {
    let domain: Cow<'static, str> = match family {
        1 => "AF_UNIX".into(),
        2 => "AF_INET".into(),
        10 => "AF_INET6".into(),
        16 => "AF_NETLINK".into(),
        33 => "AF_RXRPC".into(),
        other => format!("domain={other}").into(),
    };
    let kind = detail & SOCKET_TYPE;
    let name: Cow<'static, str> = match kind {
        1 => "SOCK_STREAM".into(),
        2 => "SOCK_DGRAM".into(),
        3 => "SOCK_RAW".into(),
        other => format!("type={other}").into(),
    };
    let esp = if kind == SOCK_RAW && protocol == IPPROTO_ESP {
        ", IPPROTO_ESP=50"
    } else {
        ""
    };
    format!("Socket creation requested ({domain}, {name}{esp})")
}

fn dup_target(descriptor: u32) -> Cow<'static, str> {
    match descriptor {
        0 => "stdin".into(),
        1 => "stdout".into(),
        2 => "stderr".into(),
        other => format!("fd {other}").into(),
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
        _ => return format!("option={option}").into(),
    }
    .into()
}

#[cfg(test)]
mod tests;

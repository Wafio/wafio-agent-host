//! The filename and arguments of an event as the control plane stores them.

use std::borrow::Cow;

use wafio_host_model::trace::TraceEvent;

/// Whether the event's filename names a file.
pub(crate) fn names_a_file(event_name: &str) -> bool {
    matches!(
        event_name,
        "openat" | "unlink" | "rename" | "chmod" | "chown" | "execve" | "execveat"
    )
}

/// Kinds whose filename field holds whatever the record had there; it is dropped.
fn has_no_filename(event_name: &str) -> bool {
    matches!(
        event_name,
        "connect"
            | "connect_exit"
            | "accept"
            | "bind"
            | "socket"
            | "listen"
            | "sendto"
            | "exit"
            | "kill"
            | "setuid"
            | "setgid"
            | "ptrace"
            | "finit_module"
            | "init_module"
            | "mprotect"
            | "dup3"
            | "pipe2"
            | "prctl"
            | "bpf"
            | "exec_exit"
    )
}

pub(crate) fn stored_filename(event: &TraceEvent) -> Cow<'_, str> {
    if has_no_filename(event.name) {
        Cow::Borrowed("")
    } else if names_a_file(event.name) {
        clean(&event.filename)
    } else {
        Cow::Borrowed(&event.filename)
    }
}

/// The arguments of a `rename` hold the new path.
pub(crate) fn stored_args(event: &TraceEvent) -> Cow<'_, str> {
    if event.name == "rename" {
        clean(&event.args)
    } else {
        Cow::Borrowed(&event.args)
    }
}

/// An absolute path without `.`, `..` and repeated or trailing separators, as `filepath.Clean` writes it. A relative
/// path is left as it is.
fn clean(path: &str) -> Cow<'_, str> {
    let Some(rest) = path.strip_prefix('/') else {
        return Cow::Borrowed(path);
    };
    if rest.is_empty() || rest.split('/').all(|part| !matches!(part, "" | "." | "..")) {
        return Cow::Borrowed(path);
    }
    let mut parts = Vec::new();
    for part in rest.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            _ => parts.push(part),
        }
    }
    Cow::Owned(format!("/{}", parts.join("/")))
}

#[cfg(test)]
mod tests;

use super::*;

fn event(kind: u32) -> TraceEvent {
    TraceEvent {
        kind,
        ..TraceEvent::default()
    }
}

#[test]
fn each_kind_says_what_it_did() {
    type Set = fn(&mut TraceEvent);
    let cases: &[(u32, Set, &str)] = &[
        (
            EventKind::EXECVE,
            |e| (e.filename, e.args) = ("/bin/ls".into(), "-l /tmp".into()),
            "Executed: /bin/ls -l /tmp",
        ),
        (
            EventKind::EXECVEAT,
            |e| e.filename = "/bin/sh".into(),
            "Executed: /bin/sh",
        ),
        (
            EventKind::OPENAT,
            |e| e.filename = "/etc/passwd".into(),
            "Opened /etc/passwd (read)",
        ),
        (
            EventKind::OPENAT,
            |e| (e.filename, e.flags) = ("/tmp/a".into(), 0x241),
            "Opened /tmp/a (write)",
        ),
        (
            EventKind::OPENAT,
            |e| (e.filename, e.flags) = ("/tmp/a".into(), 2),
            "Opened /tmp/a (read/write)",
        ),
        (
            EventKind::OPENAT,
            |e| (e.filename, e.flags) = ("/tmp/a".into(), 3),
            "Opened /tmp/a (read)",
        ),
        (
            EventKind::OPENAT,
            |e| {
                (e.filename, e.activity_outcome, e.return_value) =
                    ("/nope".into(), ActivityOutcome::Failure, -2)
            },
            "Open of /nope failed: no such file or directory (read)",
        ),
        (
            EventKind::OPENAT,
            |e| (e.filename, e.activity_outcome) = ("/x".into(), ActivityOutcome::Failure),
            "Open of /x failed: result 0 (read)",
        ),
        (
            EventKind::CONNECT,
            |e| (e.address, e.port) = ("10.0.0.1".parse().ok(), 443),
            "TCP connect to 10.0.0.1:443",
        ),
        (
            EventKind::CONNECT,
            |e| (e.address, e.port) = ("10.0.0.2".parse().ok(), 53),
            "DNS connect to 10.0.0.2:53",
        ),
        (EventKind::CONNECT, |e| e.port = 80, "Outbound connection"),
        (
            EventKind::CONNECT,
            |e| e.address = "10.0.0.1".parse().ok(),
            "Outbound connection",
        ),
        (
            EventKind::ACCEPT,
            |e| e.detail = 7,
            "Accepted connection on fd 7",
        ),
        (
            EventKind::CLONE,
            |e| e.detail = 1234,
            "Forked child PID 1234",
        ),
        (
            EventKind::EXIT,
            |e| e.return_value = -1,
            "Process exited (code=-1)",
        ),
        (
            EventKind::KILL,
            |e| (e.detail, e.flags) = (9, 42),
            "Sent signal 9 to PID 42",
        ),
        (
            EventKind::UNLINK,
            |e| e.filename = "/tmp/x".into(),
            "Deleted: /tmp/x",
        ),
        (
            EventKind::RENAME,
            |e| (e.filename, e.args) = ("/a".into(), "/b".into()),
            "Renamed: /a \u{2192} /b",
        ),
        (
            EventKind::CHMOD,
            |e| (e.filename, e.flags) = ("/f".into(), 0o755),
            "Changed permissions of /f to 0755",
        ),
        (
            EventKind::CHMOD,
            |e| (e.filename, e.flags) = ("/f".into(), 0o4755),
            "Changed permissions of /f to 4755",
        ),
        (
            EventKind::CHOWN,
            |e| (e.filename, e.detail) = ("/f".into(), 33),
            "Changed owner of /f to uid=33",
        ),
        (EventKind::SETUID, |_| {}, "setuid(0) requested"),
        (EventKind::SETGID, |e| e.detail = 5, "setgid(5) requested"),
        (
            EventKind::PTRACE,
            |e| e.flags = 77,
            "ptrace(PTRACE_TRACEME) on PID 77",
        ),
        (
            EventKind::PTRACE,
            |e| (e.detail, e.flags) = (4, 77),
            "ptrace(PTRACE_POKETEXT) on PID 77",
        ),
        (
            EventKind::PTRACE,
            |e| (e.detail, e.flags) = (5, 77),
            "ptrace(PTRACE_POKEDATA) on PID 77",
        ),
        (
            EventKind::PTRACE,
            |e| (e.detail, e.flags) = (16, 77),
            "ptrace(PTRACE_ATTACH) on PID 77",
        ),
        (
            EventKind::PTRACE,
            |e| (e.detail, e.flags) = (0x4206, 77),
            "ptrace(PTRACE_SEIZE) on PID 77",
        ),
        (
            EventKind::PTRACE,
            |e| (e.detail, e.flags) = (99, 77),
            "ptrace(request=99) on PID 77",
        ),
        (
            EventKind::MOUNT,
            |e| (e.filename, e.args) = ("/dev/sda1".into(), "/mnt".into()),
            "Mounted /dev/sda1 on /mnt",
        ),
        (
            EventKind::UMOUNT,
            |e| e.filename = "/mnt".into(),
            "Unmounted /mnt",
        ),
        (
            EventKind::FINIT_MODULE,
            |e| (e.detail, e.args) = (3, "a=b".into()),
            "Kernel module loaded (fd=3, params=a=b)",
        ),
        (
            EventKind::INIT_MODULE,
            |e| e.detail = 4,
            "Kernel module loaded (fd=4, params=)",
        ),
        (
            EventKind::MPROTECT,
            |_| {},
            "mprotect() \u{2014} memory made executable",
        ),
        (
            EventKind::MPROTECT,
            |e| e.flags = 2,
            "mprotect(W) \u{2014} memory made executable",
        ),
        (
            EventKind::MPROTECT,
            |e| e.flags = 5,
            "mprotect(RX) \u{2014} memory made executable",
        ),
        (
            EventKind::MPROTECT,
            |e| e.flags = 7,
            "mprotect(RWX) \u{2014} W^X violation (JIT runtimes do this; shellcode indicator otherwise)",
        ),
        (
            EventKind::MPROTECT,
            |e| e.flags = 6,
            "mprotect(WX) \u{2014} W^X violation (JIT runtimes do this; shellcode indicator otherwise)",
        ),
        (
            EventKind::BIND,
            |e| (e.address, e.port) = ("0.0.0.0".parse().ok(), 80),
            "Bound to 0.0.0.0:80",
        ),
        (EventKind::BIND, |e| e.port = 80, "Bound port 80"),
        (
            EventKind::BIND,
            |e| e.address = "0.0.0.0".parse().ok(),
            "Bound port 0",
        ),
        (
            EventKind::LISTEN,
            |e| (e.detail, e.flags) = (3, 128),
            "Listening on fd 3 (backlog=128)",
        ),
        (
            EventKind::DUP3,
            |e| e.detail = 5,
            "Duplicated fd 5 \u{2192} stdin",
        ),
        (
            EventKind::DUP3,
            |e| (e.detail, e.flags) = (5, 1),
            "Duplicated fd 5 \u{2192} stdout",
        ),
        (
            EventKind::DUP3,
            |e| (e.detail, e.flags) = (5, 2),
            "Duplicated fd 5 \u{2192} stderr",
        ),
        (
            EventKind::DUP3,
            |e| (e.detail, e.flags) = (5, 7),
            "Duplicated fd 5 \u{2192} fd 7",
        ),
        (EventKind::PIPE2, |_| {}, "Pipe created"),
        (EventKind::PRCTL, |e| e.detail = 4, "prctl(PR_SET_DUMPABLE)"),
        (EventKind::PRCTL, |e| e.detail = 15, "prctl(PR_SET_NAME)"),
        (EventKind::PRCTL, |e| e.detail = 22, "prctl(PR_SET_SECCOMP)"),
        (
            EventKind::PRCTL,
            |e| e.detail = 24,
            "prctl(PR_CAPBSET_DROP)",
        ),
        (
            EventKind::PRCTL,
            |e| e.detail = 38,
            "prctl(PR_SET_NO_NEW_PRIVS)",
        ),
        (EventKind::PRCTL, |e| e.detail = 47, "prctl(PR_CAP_AMBIENT)"),
        (EventKind::PRCTL, |e| e.detail = 1, "prctl(option=1)"),
        (
            EventKind::MEMFD_CREATE,
            |e| e.filename = "jit".into(),
            "memfd_create(jit) requested",
        ),
    ];
    for (kind, set, want) in cases {
        let mut event = event(*kind);
        set(&mut event);
        assert_eq!(describe(&event), *want);
    }
}

#[test]
fn socket_names_its_family_type_and_the_esp_protocol() {
    let cases = [
        (1, 1, 0, "AF_UNIX, SOCK_STREAM"),
        (2, 2, 0, "AF_INET, SOCK_DGRAM"),
        (10, 3, 0, "AF_INET6, SOCK_RAW"),
        (16, 0x80801, 0, "AF_NETLINK, SOCK_STREAM"),
        (33, 2, 0, "AF_RXRPC, SOCK_DGRAM"),
        (5, 5, 0, "domain=5, type=5"),
        (2, 3, 50, "AF_INET, SOCK_RAW, IPPROTO_ESP=50"),
        (2, 3, 6, "AF_INET, SOCK_RAW"),
        (2, 1, 50, "AF_INET, SOCK_STREAM"),
    ];
    for (family, detail, protocol, want) in cases {
        assert_eq!(
            socket(family, detail, protocol),
            format!("Socket creation requested ({want})")
        );
    }
}

#[test]
fn a_kind_without_words_of_its_own_uses_the_table_and_an_unknown_one_says_nothing() {
    let table = event_kind(EventKind::SENDTO).map(|kind| kind.description);
    assert_eq!(Some(&*describe(&event(EventKind::SENDTO))), table);
    assert!(!describe(&event(EventKind::SENDTO)).is_empty());
    assert_eq!(describe(&event(0xffff)), "");
}

/// A description that has to grow costs the ring thread a second allocation.
#[test]
fn a_description_gets_its_room_at_once() {
    let path = "/var/lib/application/releases/current/cache/templates/index.compiled";
    let mut open = event(EventKind::OPENAT);
    open.filename = path.into();
    let mut exec = event(EventKind::EXECVE);
    (exec.filename, exec.args) = (path.into(), path.into());
    for event in [open, exec] {
        let Cow::Owned(text) = describe(&event) else {
            panic!("a built description");
        };
        assert_eq!(text.capacity(), text.len(), "{text}");
    }
}

use std::collections::BTreeMap;

use serde::Deserialize;
use serde_json::{Value, json};
use wafio_host_bpf::abi::EVENT_ARGS_UNREADABLE;
use wafio_host_golden::{Case, load};

use super::*;
use crate::test_support::{FakeDirs, Record};

mod marks;

#[derive(Deserialize)]
struct Input {
    record: String,
    boot_offset_ns: i64,
    event_id_prefix: String,
    cwd: Option<String>,
    #[serde(default)]
    fds: Option<BTreeMap<String, String>>,
}

fn bytes(hex: &str) -> Vec<u8> {
    let digit = |byte: u8| char::from(byte).to_digit(16).expect("a hex digit");
    hex.as_bytes()
        .chunks(2)
        .map(|pair| u8::try_from(digit(pair[0]) * 16 + digit(pair[1])).expect("a byte"))
        .collect()
}

fn replayed(input: &Input) -> Value {
    let fds = input.fds.iter().flatten();
    let dirs = FakeDirs {
        cwd: input.cwd.clone(),
        fds: fds
            .map(|(fd, target)| (fd.parse().expect("a descriptor"), target.clone()))
            .collect(),
    };
    let decoder = Decoder::new(
        input.boot_offset_ns,
        input.event_id_prefix.as_str().into(),
        Box::new(dirs),
    );
    match decoder.decode(&bytes(&input.record)) {
        Ok(Observed { event, .. }) => {
            json!({ "monotonic_ns": event.monotonic_ns, "event": event })
        }
        Err(error) => json!({ "error": error.to_string() }),
    }
}

#[test]
fn records_of_each_kind_match_the_golden_events() {
    for case in load::<Vec<Case<Input>>>("decode_events") {
        case.check(&replayed(&case.input));
    }
}

#[test]
fn edge_records_match_the_golden_events() {
    for case in load::<Vec<Case<Input>>>("decode_edges") {
        case.check(&replayed(&case.input));
    }
}

fn decoded(record: &Record) -> TraceEvent {
    let decoder = Decoder::new(0, "boot".into(), Box::new(FakeDirs::default()));
    decoder
        .decode(record.bytes())
        .expect("a whole record")
        .event
}

#[test]
fn a_kill_says_what_became_of_the_signal() {
    let cases = [
        (0, 0, SignalOutcome::Unknown, 0),
        (1, 0, SignalOutcome::Accepted, 0),
        (1, 1, SignalOutcome::Failed, 1),
    ];
    for (attempted, result, outcome, error) in cases {
        let mut record = Record::new(EventKind::EXECVE);
        record.action(2).signal(attempted, result);
        let event = decoded(&record);
        assert_eq!(
            (event.signal_outcome, event.signal_error),
            (Some(outcome), error)
        );
    }
    let mut record = Record::new(EventKind::EXECVE);
    record.signal(1, 0);
    assert_eq!(decoded(&record).signal_outcome, None);
}

#[test]
fn only_an_exit_probe_knows_whether_the_call_worked() {
    use ActivityOutcome::{Attempt, Failure, Success};
    let cases = [
        (EventKind::CONNECT, 0, 0, Attempt),
        (EventKind::CONNECT_EXIT, 0, 0, Success),
        (EventKind::CONNECT_EXIT, -111, 0, Failure),
        (EventKind::OPENAT, 7, EVENT_OPEN_RESULT, Success),
        (EventKind::OPENAT, 0, EVENT_OPEN_RESULT, Success),
        (EventKind::OPENAT, -13, EVENT_OPEN_RESULT, Failure),
        (EventKind::OPENAT, -13, 0, Attempt),
        (EventKind::OPENAT, -13, EVENT_ARGS_UNREADABLE, Attempt),
        (EventKind::UNLINK, -13, EVENT_OPEN_RESULT, Attempt),
    ];
    for (kind, value, flags, outcome) in cases {
        let mut record = Record::new(kind);
        record.return_value(value).proc_flags(flags);
        assert_eq!(
            decoded(&record).activity_outcome,
            outcome,
            "{kind} {value} {flags}"
        );
    }
}

#[test]
fn a_failed_open_says_why_and_is_not_called_opened() {
    let mut record = Record::new(EventKind::OPENAT);
    record
        .filename(b"/etc/shadow")
        .return_value(-13)
        .proc_flags(EVENT_OPEN_RESULT);
    let failed = decoded(&record);
    assert_eq!(
        &*failed.description,
        "Open of /etc/shadow failed: permission denied (read)"
    );
    let wire = serde_json::to_value(&failed).expect("JSON");
    assert_eq!(
        (&wire["ret_val"], &wire["activity_outcome"]),
        (&json!(-13), &json!("failure"))
    );
    record.return_value(0).proc_flags(0);
    let attempt = decoded(&record);
    assert_eq!(&*attempt.description, "Opened /etc/shadow (read)");
    assert_eq!(
        serde_json::to_value(&attempt).expect("JSON").get("ret_val"),
        None
    );
}

#[test]
fn an_open_says_what_could_not_be_read() {
    let mut record = Record::new(EventKind::OPENAT);
    record
        .filename(b"/etc//passwd")
        .flags(2)
        .proc_flags(EVENT_ARGS_UNREADABLE);
    let unreadable = decoded(&record);
    assert!(unreadable.args_unreadable);
    assert_eq!(unreadable.severity, Severity::High);
    assert_eq!(
        &*unreadable.description,
        "Opened /etc//passwd (read/write) [open_how unreadable: treated as read-write]"
    );
    record.flags(0).proc_flags(EVENT_PATH_LATE);
    assert_eq!(
        &*decoded(&record).description,
        "Opened /etc//passwd (read) [path read at exit]"
    );
    record.filename(b"");
    assert_eq!(
        &*decoded(&record).description,
        "Opened  (read) [path unreadable]"
    );
    let mut other = Record::new(EventKind::UNLINK);
    other
        .filename(b"/x")
        .proc_flags(EVENT_PATH_LATE | EVENT_ARGS_UNREADABLE);
    let unlink = decoded(&other);
    assert_eq!(
        &*unlink.description,
        "Deleted: /x [arguments unreadable] [path read at exit]"
    );
    assert!(unlink.args_unreadable);
}

#[test]
fn the_tail_of_a_short_record_is_not_read() {
    let mut record = Record::new(EventKind::RENAME);
    record.proc_flags(PROC_PROTECTED).process_start(77);
    assert!(decoded(&record).exe_verified);
    assert_eq!(decoded(&record).process_start_ns, 77);
    record.truncate(SHORTEST + 4);
    assert!(!decoded(&record).exe_verified);
    record.truncate(SHORTEST);
    assert_eq!(decoded(&record).process_start_ns, 77);
    record.truncate(SHORTEST - 1);
    let decoder = Decoder::new(0, "boot".into(), Box::new(FakeDirs::default()));
    let error = decoder.decode(record.bytes()).expect_err("too short");
    assert_eq!(error.to_string(), "trace event too short: 1431 < 1432");
}

#[test]
fn a_kind_that_writes_no_path_has_none() {
    let without = [
        EventKind::SENDTO,
        EventKind::CONNECT,
        EventKind::CONNECT_EXIT,
        EventKind::SOCKET,
        EventKind::ACCEPT,
        EventKind::SETUID,
        EventKind::SETGID,
        EventKind::KILL,
        EventKind::BPF,
    ];
    for kind in without {
        let mut record = Record::new(kind);
        record.filename(b"/etc/shadow");
        assert_eq!(&*decoded(&record).filename, "", "{kind}");
    }
    let mut record = Record::new(EventKind::OPENAT);
    record.filename(b"/etc/shadow");
    assert_eq!(&*decoded(&record).filename, "/etc/shadow");
}

/// Reads the hooks: every hook that writes `evt->filename` must be a kind the decoder keeps the path of, and no other.
#[test]
fn the_kinds_with_a_path_are_those_whose_hook_writes_one() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../internal/ebpf/bpf");
    let read =
        |file: &str| std::fs::read_to_string(format!("{dir}/{file}")).expect("the BPF source");
    let header = read("wafio_trace.h");
    let ids: BTreeMap<&str, u32> = header
        .lines()
        .filter_map(|line| {
            let mut words = line
                .strip_prefix("#define TRACE_EVENT_")?
                .split_whitespace();
            Some((words.next()?, words.next()?.parse().ok()?))
        })
        .collect();
    let source = read("wafio_trace.c");
    assert!(
        source.contains("evt->filename[0] = 0;"),
        "new_event no longer clears the path"
    );
    // A copy into the field, or one of the readers that fill it.
    let writes = [
        "(evt->filename,",
        "(&evt->filename,",
        "trace_read_path(evt,",
        "trace_read_exec_path(evt,",
        "trace_read_name(evt,",
        "trace_read_rename(evt,",
    ];
    let mut with_path = BTreeMap::new();
    let call = "new_event(TRACE_EVENT_";
    for (at, _) in source.match_indices(call) {
        let rest = &source[at + call.len()..];
        let name =
            rest.split(|c: char| !(c.is_ascii_uppercase() || c == '_' || c.is_ascii_digit()));
        let id = name
            .take(1)
            .find_map(|name| ids.get(name))
            .expect("a kind of the header");
        // A hook that waits for the end of its call hands the event on instead of submitting it.
        let body = rest.split("submit_event").next().unwrap_or(rest);
        let body = body.split("trace_path_submit").next().unwrap_or(body);
        *with_path.entry(*id).or_insert(false) |= writes.iter().any(|write| body.contains(write));
    }
    assert!(
        with_path.len() >= 25,
        "found only {} hooks",
        with_path.len()
    );
    for (id, writes) in with_path {
        assert_eq!(writes_filename(id), writes, "kind {id}");
    }
}

#[test]
fn an_id_holds_the_prefix_whole_whatever_its_length() {
    for prefix in ["boot".to_owned(), "b".repeat(200)] {
        let dirs = Box::new(FakeDirs::default());
        let decoder = Decoder::new(0, prefix.as_str().into(), dirs);
        let record = Record::new(1);
        let event = decoder
            .decode(record.bytes())
            .expect("a whole record")
            .event;
        assert_eq!(&*event.id, format!("{prefix}:1:4242:1"));
    }
}

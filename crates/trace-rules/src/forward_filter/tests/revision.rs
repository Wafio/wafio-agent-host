//! The decisions of one revision, pinned by the digest the control plane records for it. A change of any of them needs
//! a new `FORWARD_REVISION` on both sides.

use ring::digest::{Context, SHA256};
use serde::Deserialize;
use serde_json::{Value, json};

use super::super::*;
use crate::test_events::{container, event};

/// The inputs of the control plane's own corpus: its process names, watched paths, event kinds and filter.
#[derive(Deserialize)]
struct Corpus {
    digest: String,
    comms: Vec<String>,
    paths: Vec<String>,
    path_events: Vec<String>,
    no_path_events: Vec<String>,
    filter: String,
}

fn open(comm: &str, path: &str, flags: u32, uid: u32, severity: u32) -> Value {
    json!({"event_name": "openat", "category": "file", "comm": comm, "filename": path,
           "flags": flags, "uid": uid, "severity": severity})
}

/// Calls `emit` with each event, in the control plane's order.
fn events(corpus: &Corpus, mut emit: impl FnMut(Value)) {
    let mut count = 0;
    let mut add = |mut event: Value| {
        event["pid"] = json!(100 + count % 7);
        event["process_start_ns"] = json!("1");
        count += 1;
        emit(event);
    };
    by_process(&corpus.comms, &mut add);
    by_path(corpus, &mut add);
    for name in &corpus.no_path_events {
        without_path(name, &mut add);
    }
    acted_on_and_completed(&mut add);
}

/// Each process name against files of rising sensitivity.
fn by_process(comms: &[String], add: &mut impl FnMut(Value)) {
    for comm in comms {
        for path in [
            "/usr/lib/x",
            "/etc/ssl/certs/ca.pem",
            "/etc/hosts",
            "/etc/crontab",
            "/etc/sudoers",
            "/etc/shadow",
        ] {
            for flags in [0, 1] {
                for severity in [0, 2] {
                    add(open(comm, path, flags, 0, severity));
                }
            }
        }
    }
}

/// Each watched path, opened by one program of each kind and named by each event that carries a path.
fn by_path(corpus: &Corpus, add: &mut impl FnMut(Value)) {
    for path in &corpus.paths {
        for comm in [
            "sshd",
            "apt",
            "systemd",
            "NetworkManager",
            "postgres",
            "containerd",
            "prometheus",
            "nginx",
            "bash",
            "unknown-proc",
        ] {
            for flags in [0, 2, 64, 512] {
                for uid in [0, 1000] {
                    for severity in [0, 1, 3] {
                        add(open(comm, path, flags, uid, severity));
                    }
                }
            }
        }
        for name in &corpus.path_events {
            let category = match name.as_str() {
                "execve" | "execveat" => "process",
                "chmod" | "chown" => "file,security",
                _ => "file",
            };
            add(
                json!({"event_name": name, "category": category, "comm": "bash", "parent_comm": "nginx",
                       "filename": path, "args": path, "path_unresolved": !path.starts_with('/')}),
            );
        }
    }
}

/// An event kind that carries no path, over addresses, ports and address families.
fn without_path(name: &str, add: &mut impl FnMut(Value)) {
    let category = match name {
        "exit" | "kill" | "dup3" | "pipe2" | "exec_exit" => "process",
        "setuid" | "setgid" | "ptrace" | "finit_module" | "init_module" | "mprotect" | "prctl"
        | "bpf" => "security",
        _ => "network",
    };
    for address in [
        "",
        "127.0.0.1",
        "10.0.0.1",
        "10.9.9.9",
        "8.8.8.8",
        "::1",
        "2001:db8::1",
        "100.64.0.1",
        "224.0.0.1",
        "255.255.255.255",
        "fe80::1",
        "::ffff:8.8.8.8",
        "garbage",
    ] {
        for port in [53, 5432, 8443] {
            for severity in [0, 1, 2] {
                add(
                    json!({"event_name": name, "category": category, "comm": "curl",
                           "filename": "/etc/shadow", "addr": address, "port": port,
                           "addr_family": 2, "severity": severity}),
                );
            }
        }
    }
    for family in [1, 2, 10, 16, 33] {
        add(
            json!({"event_name": name, "category": category, "comm": "dockerd", "parent_comm": "sh",
                   "grandparent_comm": "cron", "addr_family": family, "detail": family,
                   "gid": family + 9, "flags": 50}),
        );
    }
}

/// Events the kernel acted on, and updates that complete an earlier event.
fn acted_on_and_completed(add: &mut impl FnMut(Value)) {
    for comm in ["sshd", "quiet", "app"] {
        for verified in [false, true] {
            for action in [0, 1, 2] {
                for update in [false, true] {
                    add(
                        json!({"event_name": "setuid", "category": "security", "comm": comm,
                               "exe_verified": verified, "action": action, "outcome_update": update,
                               "uid": 1000}),
                    );
                    add(
                        json!({"event_name": "openat", "category": "file", "comm": comm,
                               "filename": "/data/f", "exe_verified": verified, "action": action,
                               "outcome_update": update, "is_container": verified,
                               "container_image": "nginx:1.27", "container_name": format!("noisy-{comm}")}),
                    );
                }
            }
        }
    }
}

#[test]
fn decisions_are_those_the_control_plane_records_for_this_revision() {
    let corpus: Corpus =
        serde_json::from_str(include_str!("revision_corpus.json")).expect("corpus");
    let filter = ForwardFilter::parse(corpus.filter.as_bytes()).expect("filter");
    let mut hash = Context::new(&SHA256);
    let mut count = 0;
    events(&corpus, |json| {
        count += 1;
        let event = event(&json);
        let container = container(&json);
        let (verdict, rule) = match filter.decide(&event, container.as_ref()) {
            Verdict::Send => (0, String::new()),
            Verdict::Suppressed { rule_id } => (1, rule_id),
            Verdict::NotStored { rule_id } => (2, rule_id.unwrap_or_default()),
        };
        let classified = assess(&event);
        let ruling = filter.rules.apply(&event, &classified, container.as_ref());
        let correlates = filter.correlates(&event, ruling.severity, &classified.filename);
        hash.update(
            format!(
                "{verdict}|{rule}|{}|{}|{}|{}|{}|{correlates}|{}\n",
                ruling.suppressed,
                ruling.rule_id.unwrap_or_default(),
                classified.severity.number(),
                ruling.severity.number(),
                classified.filename,
                stored(&event, classified.severity, ruling.severity),
            )
            .as_bytes(),
        );
    });
    assert!(count > 40_000);
    let digest: String = hash
        .finish()
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    assert_eq!(digest, corpus.digest);
}

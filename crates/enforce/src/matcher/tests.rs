use std::net::IpAddr;

use serde::Deserialize;
use serde_json::json;
use wafio_host_golden::{Case, assert_matches, load};
use wafio_host_model::trace::{Action, EnforcementPolicy, Severity, TraceEvent};

use super::{Matcher, Rule};
use crate::enforcer::accept;

#[derive(Deserialize)]
struct Input {
    policies: Option<Vec<EnforcementPolicy>>,
    event: Event,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Event {
    event_name: String,
    severity: u32,
    comm: String,
    filename: String,
    uid: u32,
    port: u16,
    addr: String,
    action: u32,
    policy_id: u32,
}

#[test]
fn the_verdict_on_an_event_is_the_recorded_one() {
    for case in load::<Vec<Case<Input>>>("policy_match") {
        let matcher =
            Matcher::new(accept(case.input.policies.clone().unwrap_or_default()).unwrap());
        let input = &case.input.event;
        let event = TraceEvent {
            name: Box::leak(input.event_name.clone().into_boxed_str()),
            severity: Severity::from_number(input.severity).unwrap(),
            comm: input.comm.as_str().into(),
            filename: input.filename.as_str().into(),
            uid: input.uid,
            port: input.port,
            address: input.addr.parse::<IpAddr>().ok(),
            action: Action::from_number(input.action).unwrap(),
            policy_id: input.policy_id,
            ..TraceEvent::default()
        };
        let verdict = matcher.evaluate(&event);
        assert_matches(
            &case.name,
            &case.expected()["evaluate"],
            &json!({"action": verdict.action.number(), "action_name": verdict.action.name(),
                "policy_id": verdict.rule.map_or(0, Rule::id)}),
        );
    }
}

fn matches(policy: EnforcementPolicy, event: &TraceEvent) -> bool {
    let policy = EnforcementPolicy {
        id: 1,
        enabled: true,
        action: "alert".into(),
        ..policy
    };
    Matcher::new(vec![policy]).evaluate(event).rule.is_some()
}

fn named(mode: &str, term: &str) -> EnforcementPolicy {
    EnforcementPolicy {
        match_comm: term.into(),
        match_comm_mode: mode.into(),
        ..EnforcementPolicy::default()
    }
}

fn run_by(name: &'static str, comm: &str, filename: &str) -> TraceEvent {
    TraceEvent {
        name,
        comm: comm.into(),
        filename: filename.into(),
        ..TraceEvent::default()
    }
}

#[test]
fn a_term_compares_with_the_process_name_as_its_mode_says() {
    let cases = [
        ("word", "nc", "nc", true),
        ("word", "nc", "nc.openbsd", true),
        ("word", "nc", "runc", false),
        ("word", "nc", "rsync", false),
        ("word", "nc", "ncat", false),
        ("word", "python", "python3", true),
        ("word", "python", "python3.12", true),
        ("word", "php", "php-fpm8.2", true),
        ("word", "sh", "bash", false),
        ("word", "sh", "sshd", false),
        ("word", "xmrig", "XMRig", true),
        ("word", "runc:[2:init]", "runc:[2:INIT]", true),
        ("word", "émile", "ÉMILE", true),
        ("exact", "nc", "nc", true),
        ("exact", "nc", "nc.openbsd", false),
        ("exact", "NCAT", "ncat", true),
        ("exact", "systemd-journald", "systemd-journal", true),
        ("exact", "systemd-journald", "systemd-journa", false),
        // The kernel's cut falls inside the é, so no name can equal the term's.
        ("exact", "abcdefghijklmnéx", "abcdefghijklmn", false),
        ("substring", "nc", "runc", true),
        ("substring", "nc", "rsync", true),
        ("substring", "sh", "bash", true),
        ("substring", "émile", "xÉMILEx", true),
    ];
    for (mode, term, comm, expected) in cases {
        let found = matches(named(mode, term), &run_by("connect", comm, ""));
        assert_eq!(found, expected, "mode={mode} term={term} comm={comm}");
    }
}

#[test]
fn the_name_of_the_file_to_run_counts_under_the_same_mode() {
    let nc = || named("word", "nc");
    assert!(matches(nc(), &run_by("execve", "sh", "/usr/bin/nc")));
    assert!(!matches(
        nc(),
        &run_by("execve", "containerd-shim", "/usr/sbin/runc")
    ));
    // Without a file name there is no program to take a name from.
    assert!(!matches(
        named("substring", "."),
        &run_by("execve", "sh", "")
    ));
}

#[test]
fn a_file_term_counts_at_both_paths_of_a_rename() {
    let watched = EnforcementPolicy {
        match_filename: "/etc/cron.d/".into(),
        ..EnforcementPolicy::default()
    };
    let moved = |name, args: &str| TraceEvent {
        args: args.into(),
        ..run_by(name, "mv", "/tmp/x")
    };
    assert!(matches(watched.clone(), &moved("rename", "/etc/cron.d/x")));
    assert!(!matches(watched.clone(), &moved("rename", "/var/tmp/x")));
    // The arguments of another event are no path.
    assert!(!matches(watched, &moved("execve", "/etc/cron.d/x")));
}

#[test]
fn a_criterion_that_names_nothing_matches_nothing() {
    let event = run_by("connect", "nc", "/tmp/x");
    let unmatchable = [
        EnforcementPolicy {
            match_dest_port: "x,0".into(),
            ..EnforcementPolicy::default()
        },
        EnforcementPolicy {
            match_dest_ip: "2001:db8::1".into(),
            ..EnforcementPolicy::default()
        },
        EnforcementPolicy {
            match_filename: " , ".into(),
            ..EnforcementPolicy::default()
        },
        named("", " , "),
    ];
    for policy in unmatchable {
        assert!(!matches(policy.clone(), &event), "{policy:?}");
    }
}

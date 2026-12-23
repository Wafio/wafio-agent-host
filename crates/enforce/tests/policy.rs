//! Replacing the policies, and what is logged for an event.

mod support;

use support::{Setup, event, host, policy};
use wafio_host_enforce::ReplaceError;
use wafio_host_model::trace::{
    Action, EnforcementEntry, EnforcementMode, EnforcementPolicy, PolicyHits, SignalOutcome,
    TraceEvent,
};

fn kernel_rule_policy(id: u32, action: &str) -> EnforcementPolicy {
    EnforcementPolicy {
        event_types: vec!["execve".into()],
        kernel_enforce: true,
        ..policy(id, action)
    }
}

fn rows(host: &support::Host) -> Vec<EnforcementEntry> {
    let mut rows = host.enforcer.recent_log(0);
    rows.reverse();
    rows
}

#[tokio::test]
async fn a_new_list_keeps_the_hits_and_a_refused_one_changes_nothing() {
    let host = host().await;
    host.replace(vec![policy(7, "alert"), policy(3, "alert")]);
    host.enforcer.on_event(&mut event("execve"));
    let hits = [(3, 1), (7, 1)].map(|(policy_id, hit_count)| PolicyHits {
        policy_id,
        hit_count,
    });
    assert_eq!(host.enforcer.policy_hits(), hits);

    let report = host.replace(vec![policy(7, "alert"), policy(3, "alert")]);
    assert_eq!((report.policies, report.kernel_rules), (2, 0));
    assert_eq!(host.enforcer.policy_hits(), hits);
    let listed: Vec<(u32, u64)> = (host.enforcer.policies().iter())
        .map(|p| (p.id, p.hit_count))
        .collect();
    assert_eq!(listed, [(3, 1), (7, 1)]);

    for broken in [
        vec![policy(1, "alert"), policy(1, "kill")],
        vec![policy(1, "alert"), policy(0, "alert")],
        vec![policy(u32::MAX, "alert")],
        vec![EnforcementPolicy {
            kill_acknowledged: false,
            ..policy(1, "kill")
        }],
    ] {
        host.enforcer.replace_policies(broken).unwrap_err();
        assert_eq!(host.enforcer.policy_hits(), hits);
    }

    host.replace(Vec::new());
    assert!(host.enforcer.policies().is_empty());
}

/// An object without a rule map takes no rule, and the status must say so.
#[tokio::test]
async fn the_status_says_whether_the_object_enforces_in_the_kernel() {
    for (rules_capacity, enforces) in [(64, true), (0, false)] {
        let setup = Setup {
            rules_capacity,
            ..Setup::default()
        };
        let host = setup.start().await;
        assert_eq!(host.enforcer.status().kernel_enforces, enforces);
    }
}

#[tokio::test]
async fn a_failed_write_of_the_kernel_rules_keeps_the_old_policies_and_rules() {
    let setup = Setup {
        rules_capacity: 2,
        ..Setup::default()
    };
    let host = setup.start().await;
    let on = |id, action, kinds: &[&str]| EnforcementPolicy {
        event_types: kinds.iter().map(|kind| (*kind).to_owned()).collect(),
        ..kernel_rule_policy(id, action)
    };
    host.replace(vec![on(1, "alert", &["execve", "openat"])]);
    let before = host.rules.entries();
    assert_eq!(before.len(), 2);

    // The third rule finds no room after the two before it were rewritten.
    let refused =
        host.enforcer
            .replace_policies(vec![on(2, "kill", &["execve", "openat", "unlink"])]);
    assert!(
        matches!(refused, Err(ReplaceError::Kernel(_))),
        "{refused:?}"
    );
    assert_eq!(host.enforcer.policies()[0].id, 1);
    assert_eq!(host.rules.entries(), before);
}

#[tokio::test]
async fn a_kill_policy_only_alerts_on_the_new_name_of_a_rename() {
    let host = host().await;
    host.replace(vec![EnforcementPolicy {
        event_types: vec!["rename".into()],
        match_filename: "/etc/shadow".into(),
        ..policy(1, "kill")
    }]);
    let renaming = |from: &str, to: &str| TraceEvent {
        filename: from.into(),
        args: to.into(),
        ..event("rename")
    };
    // A password tool replaces the file this way.
    let mut replacing = renaming("/etc/nshadow", "/etc/shadow");
    host.enforcer.on_event(&mut replacing);
    assert_eq!((replacing.action, replacing.policy_id), (Action::Alert, 1));
    assert!(host.signals.killed().is_empty());
    assert!(host.deferred.entries().is_empty());
    let row = host.enforcer.recent_log(1).remove(0);
    assert_eq!((row.action, row.success), (Action::Alert, true));
    assert_eq!(
        row.failure_reason,
        "alert only, no kill: the match is on a rename target, or a path or argument that is not certain"
    );
    assert_eq!(host.enforcer.policy_hits()[0].hit_count, 1);

    let mut taking = renaming("/etc/shadow", "/tmp/x");
    host.enforcer.on_event(&mut taking);
    assert_eq!(taking.action, Action::Kill);
    assert_eq!(host.signals.killed().len(), 1);
}

#[tokio::test]
async fn every_field_that_narrows_a_kill_is_compared() {
    // A new `match_` field belongs in `narrows`, in the matcher and in the samples below.
    let shown = format!("{:#?}", EnforcementPolicy::default());
    let fields: Vec<&str> = (shown.lines())
        .filter_map(|line| line.trim().split(':').next())
        .filter(|name| name.starts_with("match_"))
        .collect();
    assert_eq!(
        fields,
        [
            "match_comm",
            "match_comm_mode",
            "match_filename",
            "match_uid",
            "match_dest_port",
            "match_dest_ip"
        ]
    );

    let samples = |hit: bool| {
        let pick =
            |matching: &str, missing: &str| String::from(if hit { matching } else { missing });
        let none = EnforcementPolicy::default;
        [
            EnforcementPolicy {
                match_comm: pick("curl", "wget"),
                ..none()
            },
            EnforcementPolicy {
                match_filename: pick("/usr/bin/curl", "/dev/shm/"),
                ..none()
            },
            EnforcementPolicy {
                match_uid: Some(if hit { 1000 } else { 1001 }),
                ..none()
            },
            EnforcementPolicy {
                match_dest_port: pick("443", "4444"),
                ..none()
            },
            EnforcementPolicy {
                match_dest_ip: pick("198.51.100.7", "203.0.113.9"),
                ..none()
            },
        ]
    };
    let host = host().await;
    for (hit, expected) in [(true, Action::Kill), (false, Action::Monitor)] {
        for criterion in samples(hit) {
            let narrowed = EnforcementPolicy {
                id: 1,
                name: "narrowed".into(),
                enabled: true,
                action: "kill".into(),
                ..criterion
            };
            assert!(narrowed.narrows(), "{narrowed:?}");
            host.replace(vec![narrowed.clone()]);
            let mut seen = TraceEvent {
                comm: "curl".into(),
                filename: "/usr/bin/curl".into(),
                uid: 1000,
                address: "198.51.100.7".parse().ok(),
                port: 443,
                ..event("connect")
            };
            host.enforcer.on_event(&mut seen);
            assert_eq!(seen.action, expected, "{narrowed:?}");
        }
    }
}

#[tokio::test]
async fn what_the_kernel_did_is_logged_with_its_result() {
    let cases = [
        (Action::Alert, None, 0, true, ""),
        (Action::Kill, Some(SignalOutcome::Accepted), 0, true, ""),
        (
            Action::Kill,
            None,
            0,
            false,
            "signal outcome unknown (legacy trace object)",
        ),
        (
            Action::Kill,
            Some(SignalOutcome::Failed),
            -3,
            false,
            "kernel signal helper failed: -3",
        ),
        (
            Action::Kill,
            Some(SignalOutcome::Failed),
            -1,
            false,
            "kernel refused signal (-1): protected process or not permitted",
        ),
    ];
    let host = host().await;
    host.replace(vec![EnforcementPolicy {
        mitre_technique_id: "T1059".into(),
        tags: vec!["exec".into()],
        severity: "high".into(),
        ..kernel_rule_policy(5, "kill")
    }]);
    for (action, outcome, error, success, reason) in cases {
        let mut event = TraceEvent {
            action,
            policy_id: 5,
            signal_outcome: outcome,
            signal_error: error,
            ..event("execve")
        };
        host.enforcer.on_event(&mut event);
        let row = host.enforcer.recent_log(1).remove(0);
        assert_eq!(row.mode, EnforcementMode::Kernel);
        assert_eq!(
            (row.success, row.failure_reason.as_str()),
            (success, reason)
        );
        assert_eq!((row.policy_name.as_str(), row.action), ("policy 5", action));
        assert_eq!(row.mitre_technique_id, "T1059");
        assert_eq!(
            (row.severity.as_str(), &row.tags[..]),
            ("high", &["exec".to_owned()][..])
        );
    }
    // Once for each event: the userspace pass does not count the kernel's policy again.
    assert_eq!(host.enforcer.policy_hits()[0].hit_count, 5);
    assert_eq!(rows(&host).len(), 5);
    assert!(host.signals.killed().is_empty(), "no second kill");
}

#[tokio::test]
async fn a_kernel_alert_still_takes_a_stronger_kill_of_the_agent() {
    let host = host().await;
    host.replace(vec![
        kernel_rule_policy(1, "alert"),
        EnforcementPolicy {
            match_comm: "bash".into(),
            ..policy(2, "kill")
        },
    ]);
    let mut event = TraceEvent {
        action: Action::Alert,
        policy_id: 1,
        ..event("execve")
    };
    host.enforcer.on_event(&mut event);
    assert_eq!((event.action, event.policy_id), (Action::Kill, 2));
    let rows = rows(&host);
    let modes: Vec<_> = rows.iter().map(|row| (row.mode, row.policy_id)).collect();
    assert_eq!(
        modes,
        [
            (EnforcementMode::Kernel, 1),
            (EnforcementMode::Userspace, 2)
        ]
    );
    // The row of the agent's verdict keeps what the kernel had decided.
    assert_eq!(rows[1].event.action, Action::Alert);
}

#[tokio::test]
async fn an_alert_and_a_simulation_are_logged_and_signal_nothing() {
    let host = host().await;
    host.replace(vec![EnforcementPolicy {
        match_comm: "bash".into(),
        ..policy(1, "simulate")
    }]);
    let mut event = event("execve");
    host.enforcer.on_event(&mut event);
    assert_eq!(event.action, Action::Simulate);
    let row = host.enforcer.recent_log(1).remove(0);
    assert_eq!((row.action, row.success), (Action::Simulate, true));
    assert!(host.signals.killed().is_empty());
    assert!(host.deferred.entries().is_empty());

    host.replace(vec![policy(1, "monitor")]);
    host.enforcer.clear_log();
    let mut event = support::event("execve");
    host.enforcer.on_event(&mut event);
    assert_eq!(event.action, Action::Monitor);
    assert!(host.enforcer.recent_log(0).is_empty());
}

#[tokio::test]
async fn the_status_says_how_a_kill_reaches_its_process() {
    for (supported, deferred, mode, can_kill) in [
        (
            true,
            true,
            "pidfd_verified_start_time+deferred_exact_identity_next_hook_1s",
            true,
        ),
        (true, false, "pidfd_verified_start_time", true),
        (false, true, "deferred_exact_identity_next_hook_1s", true),
        (false, false, "unsupported", false),
    ] {
        let setup = Setup {
            supported,
            deferred,
            ..Setup::default()
        };
        let host = setup.start().await;
        host.replace(vec![policy(1, "alert")]);
        let status = host.enforcer.status();
        assert_eq!((status.termination_mode, status.can_kill), (mode, can_kill));
        assert_eq!((status.policies, status.log_dropped), (1, 0));
    }
}

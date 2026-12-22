use super::*;

fn healthy() -> SelfCheck {
    SelfCheck {
        kernel_set: true,
        kernel_entries: 3,
        matched: 3,
        ..SelfCheck::default()
    }
}

#[test]
fn a_healthy_check_is_one_short_line_and_warns_of_nothing() {
    assert_eq!(
        healthy().to_string(),
        "protected-process self-check: kernel_set=present map=trace_protected_tgids value=start_ticks \
         protected_tgids=3 matched_processes=3 userspace_guard=on"
    );
    assert_eq!(healthy().warnings(), Vec::<String>::new());
}

fn paths(paths: &[&str]) -> Vec<String> {
    paths.iter().map(|&path| path.to_owned()).collect()
}

/// A self-check, what its line must hold and what it must not.
type Case = (SelfCheck, &'static [&'static str], &'static [&'static str]);

fn expect_lines<const N: usize>(cases: [Case; N]) {
    for (check, wanted, unwanted) in cases {
        let line = check.to_string();
        assert!(!line.contains('\n'), "{line}");
        for part in wanted {
            assert!(line.contains(part), "{line} lacks {part}");
        }
        for part in unwanted {
            assert!(!line.contains(part), "{line} holds {part}");
        }
    }
}

#[test]
fn what_keeps_the_kernel_set_short_is_on_the_line() {
    expect_lines([
        (
            SelfCheck {
                proc_denied: true,
                kernel_entries: 0,
                matched: 0,
                ..healthy()
            },
            &[
                "protected_tgids=0 matched_processes=0 userspace_guard=degraded proc_access=denied",
                "hint=\"grant CAP_SYS_PTRACE",
            ],
            &["userspace_guard=on"],
        ),
        (
            SelfCheck {
                kernel_entries: 1024,
                matched: 1030,
                ..healthy()
            },
            &[
                "protected_tgids=1024",
                "matched_processes=1030",
                "kernel_missing=6",
            ],
            &[],
        ),
        (
            SelfCheck {
                matched: 4,
                ..SelfCheck::default()
            },
            &[
                "kernel_set=absent map=trace_protected_tgids protected_tgids=0 matched_processes=4",
                "note=\"trace object predates",
            ],
            &["kernel_missing"],
        ),
    ]);
}

#[test]
fn what_leaves_a_path_unprotected_is_on_the_line() {
    expect_lines([
        (
            SelfCheck {
                untrusted: paths(&["/usr/local/bin", "/usr/local/bin/kubelet"]),
                ..healthy()
            },
            &[" untrusted_owner=/usr/local/bin,/usr/local/bin/kubelet"],
            &[],
        ),
        (
            SelfCheck {
                unit_unavailable: paths(&["/usr/local/bin/wafio-waf-agent"]),
                ..healthy()
            },
            &[" unit_check=unavailable hint=", "cgroup namespace"],
            &["untrusted_owner"],
        ),
        (
            SelfCheck {
                scan_error: Some("open /proc: permission denied".to_owned()),
                kernel_entries: 0,
                matched: 0,
                ..healthy()
            },
            &[
                "protected_tgids=0",
                "scan_error=\"open /proc: permission denied\"",
            ],
            &["kernel_missing"],
        ),
        (
            SelfCheck {
                risky: paths(&["/usr/bin/python3", "bash"]),
                ..healthy()
            },
            &[" warning=risky_protected:/usr/bin/python3,bash"],
            &["hint="],
        ),
    ]);
}

#[test]
fn each_cause_without_protection_is_one_warning_line() {
    let check = SelfCheck {
        proc_denied: true,
        untrusted: vec![
            "/usr/sbin/sshd (deleted)".into(),
            "/usr/local/bin/kubelet".into(),
        ],
        unit_unavailable: vec!["/a".into(), "/b".into()],
        ..healthy()
    };
    let lines = check.warnings();
    let [denied, live, replaced, unit] = &lines[..] else {
        panic!("{lines:?}");
    };
    assert!(denied.starts_with("WARNING: ") && denied.contains("CAP_SYS_PTRACE"));
    assert!(
        live.contains("/usr/local/bin/kubelet") && live.ends_with("remove group and other write")
    );
    // A removed file cannot be chowned.
    assert!(
        replaced.contains("/usr/sbin/sshd (deleted)") && replaced.ends_with("restart the process")
    );
    assert!(!replaced.contains("make root the owner"));
    assert!(unit.contains("not protected: /a, /b: "));
    assert!(lines.iter().all(|line| !line.contains('\n')));
}

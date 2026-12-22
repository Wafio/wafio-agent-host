use serde::Deserialize;
use serde_json::{Value, json};
use wafio_host_golden::{assert_matches, load};

use super::*;

fn named(change: impl FnOnce(&mut EnforcementPolicy)) -> EnforcementPolicy {
    let mut policy = EnforcementPolicy {
        name: "p".into(),
        ..EnforcementPolicy::default()
    };
    change(&mut policy);
    policy
}

#[test]
fn policies_are_judged_as_the_control_plane_judges_them() {
    #[derive(Deserialize)]
    struct Case {
        name: String,
        policy: Value,
        expected: Value,
    }
    for case in load::<Vec<Case>>("policies") {
        let mut policy: EnforcementPolicy = serde_json::from_value(case.policy.clone()).unwrap();
        assert_matches(&case.name, &case.policy, &policy);

        let mut expected = case.expected;
        // The control plane numbers a block action of its own; the agent has none and alerts.
        if expected["action"] == 4 {
            expected["action"] = Action::Alert.number().into();
        }
        let error = check_policy(&policy).err().map(|refused| refused.0);
        let mut actual = json!({
            "narrowing": policy.narrows(),
            "action": policy.parsed_action().number(),
            "downgraded": policy.downgrade_unacknowledged_kill(),
        });
        if let Some(error) = error {
            actual["error"] = error.into();
        }
        assert_matches(&case.name, &expected, &actual);
    }
}

#[test]
fn comm_terms_are_split_and_their_modes_read() {
    #[derive(Deserialize)]
    struct Case {
        name: String,
        list: String,
        expected_terms: Vec<String>,
        // What a save stores; the agent saves no policy, so only its reading is checked.
        expected_mode: String,
    }
    for case in load::<Vec<Case>>("comm_terms") {
        assert_eq!(
            match_terms(&case.list),
            case.expected_terms,
            "{}",
            case.name
        );
        let policy = named(|p| p.match_comm_mode = case.expected_mode.clone());
        let mode = format!("{:?}", policy.comm_match()).to_lowercase();
        assert_eq!(mode, case.expected_mode, "{}", case.name);
        assert_eq!(check_policy(&policy), Ok(()), "{}", case.name);
    }
}

#[test]
fn a_policy_without_a_mode_matches_substrings() {
    assert_eq!(named(|_| {}).comm_match(), CommMatch::Substring);
}

#[test]
fn only_a_criterion_that_picks_processes_allows_an_unconfirmed_kill() {
    type Change = fn(&mut EnforcementPolicy);
    let cases: [(Change, bool); 14] = [
        (|p| p.match_filename = "///".into(), false),
        (|p| p.match_filename = "/t".into(), false),
        (|p| p.match_filename = "/dev/shm/, /".into(), false),
        (|p| p.match_filename = "/usr/local/bin".into(), false),
        (|p| p.match_filename = "/srv".into(), false),
        (|p| p.match_filename = "/USR/BIN/".into(), false),
        (|p| p.match_filename = "/dev/shm/".into(), true),
        (|p| p.match_filename = "/var/log/".into(), true),
        (|p| p.match_filename = "xmrig".into(), true),
        (|p| p.match_comm = "ncat, nc".into(), false),
        (|p| p.match_comm = "xmrig, minerd".into(), true),
        (
            |p| (p.match_comm, p.match_uid) = ("nc".into(), Some(1000)),
            true,
        ),
        (
            |p| (p.match_comm, p.match_uid) = ("xmrig".into(), Some(0)),
            true,
        ),
        (
            |p| (p.match_filename, p.match_uid) = ("/".into(), Some(0)),
            false,
        ),
    ];
    for (at, (change, narrows)) in cases.into_iter().enumerate() {
        let mut policy = named(|p| p.action = "KILL".into());
        change(&mut policy);
        assert_eq!(policy.narrows(), narrows, "case {at}");
        match check_policy(&policy) {
            Ok(()) => assert!(narrows, "case {at}"),
            Err(refused) => {
                assert!(
                    !narrows && refused.0.contains("kill_acknowledged"),
                    "case {at}: {refused}"
                );
            }
        }
        policy.kill_acknowledged = true;
        assert_eq!(check_policy(&policy), Ok(()), "case {at}");
        assert!(!policy.downgrade_unacknowledged_kill(), "case {at}");
        assert_eq!(policy.parsed_action(), Action::Kill, "case {at}");
    }
}

#[test]
fn a_value_that_would_widen_the_policy_is_refused() {
    let cases = [
        named(|p| p.min_severity = "critical ".into()),
        named(|p| p.action = "kil".into()),
        named(|p| p.event_types = vec!["missing_probe".into()]),
        named(|p| p.match_dest_port = "4444,invalid".into()),
    ];
    for policy in cases {
        assert!(check_policy(&policy).is_err(), "{policy:?}");
    }
}

#[test]
fn a_term_that_is_no_port_names_none() {
    let ports = |list: &str| named(|p| p.match_dest_port = list.into()).destination_ports();
    assert_eq!(ports("4444, 1337 ,443"), [4444, 1337, 443]);
    assert_eq!(ports("0080,,22"), [80, 22]);
    assert!(ports("44a4").is_empty());
    assert!(ports("+80,-1,0,65536").is_empty());
}

#[test]
fn the_destination_is_one_ipv4_address() {
    let address = |text: &str| named(|p| p.match_dest_ip = text.into()).destination_ip();
    let expected = Some(Ipv4Addr::new(203, 0, 113, 9));
    assert_eq!(address(" 203.0.113.9 "), expected);
    assert_eq!(address("::ffff:203.0.113.9"), expected);
    for text in [
        "",
        "host",
        "::1",
        "::203.0.113.9",
        "010.0.0.1",
        "203.0.113.9/32",
    ] {
        assert_eq!(address(text), None, "{text}");
    }
}

#[test]
fn the_kernel_enforces_only_what_it_can_evaluate() {
    let resolve = |change: fn(&mut EnforcementPolicy)| {
        let mut policy = named(|p| p.kernel_enforce = true);
        change(&mut policy);
        policy.resolve_enforcement_mode();
        assert!(policy.kernel_enforce_requested);
        assert_eq!(policy.kernel_enforce, !policy.auto_downgraded);
        (policy.enforcement_mode, policy.action)
    };
    let kernel = |action: &str| ("kernel".to_owned(), action.to_owned());
    let downgraded = |action: &str| ("downgraded".to_owned(), action.to_owned());

    assert_eq!(resolve(|p| p.action = "kill".into()), kernel("kill"));
    assert_eq!(resolve(|p| p.action = "Block".into()), kernel("alert"));
    for action in ["simulate", "DryRun", "dry-run", "shadow"] {
        let mut policy = named(|p| (p.kernel_enforce, p.action) = (true, action.into()));
        policy.resolve_enforcement_mode();
        assert_eq!(policy.enforcement_mode, "downgraded", "{action}");
    }
    assert_eq!(resolve(|p| p.match_comm = "curl".into()), downgraded(""));
    assert_eq!(resolve(|p| p.match_filename = "/x".into()), downgraded(""));
    assert_eq!(resolve(|p| p.match_uid = Some(0)), downgraded(""));
    assert_eq!(resolve(|p| p.match_dest_port = "1".into()), downgraded(""));
    assert_eq!(resolve(|p| p.match_dest_ip = " ".into()), downgraded(""));

    let mut policy = named(|p| {
        (p.kernel_enforce_requested, p.auto_downgraded) = (true, true);
        p.match_comm = "curl".into();
    });
    policy.resolve_enforcement_mode();
    assert_eq!(policy.enforcement_mode, "userspace");
    assert!(!policy.kernel_enforce_requested && !policy.auto_downgraded);
}

/// Keys the golden policies leave out because they are empty there.
#[test]
fn every_set_field_has_its_wire_name() {
    let wire = json!({
        "id": 7, "name": "n", "description": "d", "enabled": true, "event_types": ["bpf"], "min_severity": "low",
        "match_comm": "c", "match_comm_mode": "word", "match_filename": "f", "match_uid": 0, "match_dest_port": "1",
        "match_dest_ip": "192.0.2.1", "action": "alert", "kill_acknowledged": true, "mitre_technique_id": "i",
        "mitre_technique_name": "t", "mitre_tactic": "a", "severity": "high", "tags": ["x"], "kernel_enforce": true,
        "kernel_enforce_requested": true, "auto_downgraded": true, "enforcement_mode": "kernel", "created_at": "c",
        "updated_at": "u", "hit_count": 3,
    });
    let policy: EnforcementPolicy = serde_json::from_value(wire.clone()).unwrap();
    assert_eq!(serde_json::to_value(&policy).unwrap(), wire);
}

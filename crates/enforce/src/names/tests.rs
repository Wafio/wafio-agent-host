use std::collections::BTreeMap;

use serde_json::{Value, json};
use wafio_host_bpf::abi;
use wafio_host_golden::{Case, load};
use wafio_host_model::trace::{self, EnforcementPolicy, KeepNames};

use super::{keep_names, name_hash, open_names};

/// The two crates cannot share the bits: neither may depend on the other.
#[test]
fn keep_bits_equal_those_of_the_kernel() {
    assert_eq!(
        [trace::KEEP_NAME, trace::KEEP_DIRECTORY, trace::KEEP_WRITE],
        [abi::KEEP_NAME, abi::KEEP_DIRECTORY, abi::KEEP_WRITE]
    );
}

fn bits(names: &KeepNames) -> BTreeMap<&str, u8> {
    names.iter().collect()
}

#[test]
fn the_names_and_their_hashes_are_the_recorded_ones() {
    for case in load::<Vec<Case<Value>>>("keep_names") {
        match case.input.as_str() {
            Some(name) => case.check(&json!({"hash": name_hash(name)})),
            None => {
                let names = keep_names(std::iter::empty());
                let listed: Vec<Value> = bits(&names)
                    .into_iter()
                    .map(|(name, flags)| {
                        json!({"name": name, "flags": flags, "hash": name_hash(name)})
                    })
                    .collect();
                case.check(&listed);
            }
        }
    }
}

#[test]
fn the_hash_is_fnv_1a_without_ascii_case() {
    assert_eq!(name_hash(""), 0xcbf2_9ce4_8422_2325);
    assert_eq!(name_hash("a"), 0xaf63_dc4c_8601_ec8c);
    assert_eq!(name_hash("SHADOW"), name_hash("shadow"));
    assert_ne!(name_hash("shadow"), name_hash("gshadow"));
}

fn policy(action: &str, level: &str, files: &str) -> EnforcementPolicy {
    EnforcementPolicy {
        enabled: true,
        action: action.into(),
        min_severity: level.into(),
        match_filename: files.into(),
        ..EnforcementPolicy::default()
    }
}

fn only(kinds: &str, policy: EnforcementPolicy) -> EnforcementPolicy {
    EnforcementPolicy {
        event_types: vec![kinds.into()],
        ..policy
    }
}

#[test]
fn a_kill_on_opens_routes_the_names_its_terms_end_in() {
    let shadow = || policy("kill", "high", "/etc/shadow");
    let cases: [(&str, EnforcementPolicy, &[&str]); 8] = [
        ("above info", only("openat", shadow()), &["shadow"]),
        (
            "every term, lower-cased; a trailing slash names the directory",
            policy("kill", "medium", "/etc/Shadow, /etc/sudoers.d/ ,passwd"),
            // `passwd` is also part of `/etc/master.passwd`, which the agent rates higher than the kernel.
            &["master.passwd", "passwd", "shadow", "sudoers.d"],
        ),
        (
            "at info every open is routed by its kind",
            only("openat", policy("kill", "", "/etc/shadow")),
            &[],
        ),
        ("another kind", only("unlink", shadow()), &[]),
        ("an alert", policy("alert", "high", "/etc/shadow"), &[]),
        (
            "a disabled kill",
            EnforcementPolicy {
                enabled: false,
                ..shadow()
            },
            &[],
        ),
        (
            "an address",
            EnforcementPolicy {
                match_dest_ip: "203.0.113.9".into(),
                ..shadow()
            },
            &[],
        ),
        (
            "dots name nothing",
            policy("kill", "critical", "., .., "),
            &[],
        ),
    ];
    for (what, policy, expected) in cases {
        let found: Vec<String> = open_names([&policy].into_iter()).into_iter().collect();
        assert_eq!(found, expected, "{what}");
    }
}

/// The kernel rates an open by the exact path it was given. `/etc/./shadow`, or `shadow` opened from `/etc`, reaches
/// it at a low level, and only the agent raises it to the level such a policy waits for.
#[test]
fn a_kill_above_info_routes_what_the_agent_rates_higher_than_the_kernel() {
    let found = |policy: EnforcementPolicy| -> Vec<String> {
        open_names([&policy].into_iter()).into_iter().collect()
    };
    let high = ["passwd", "shadow", "sudoers", "sudoers.d"];
    assert_eq!(found(policy("kill", "high", "")), high);
    let medium = [
        "gshadow",
        "master.passwd",
        "passwd",
        "proc",
        "shadow",
        "sudoers",
        "sudoers.d",
        "sys",
    ];
    assert_eq!(found(policy("kill", "medium", "")), medium);
    assert!(found(policy("kill", "critical", "")).is_empty());
    assert_eq!(
        found(policy("kill", "high", "/etc/")),
        ["etc", "passwd", "shadow", "sudoers", "sudoers.d"]
    );
}

#[test]
fn the_files_of_policies_that_act_are_kept() {
    let watching = [
        policy("alert", "", "/opt/app/Secret.key, /srv/vault/"),
        only("openat", policy("simulate", "", "/data/x.db")),
        policy("kill", "high", "/opt/kill.me"),
        policy("monitor", "", "/opt/monitor.only"),
        EnforcementPolicy {
            enabled: false,
            ..policy("alert", "", "/opt/disabled")
        },
        only("unlink", policy("alert", "", "/opt/unlink.only")),
        EnforcementPolicy {
            match_dest_ip: "203.0.113.9".into(),
            ..policy("alert", "", "/opt/dest")
        },
    ];
    let names = keep_names(watching.iter());
    let names = bits(&names);
    let (name, directory) = (trace::KEEP_NAME, trace::KEEP_DIRECTORY);
    for (component, expected) in [
        ("secret.key", name),
        ("vault", directory),
        ("x.db", name),
        ("kill.me", name),
    ] {
        assert_eq!(names.get(component), Some(&expected), "{component}");
    }
    for component in ["monitor.only", "disabled", "unlink.only", "dest"] {
        assert_eq!(names.get(component), None, "{component}");
    }

    // A policy widens the bits of a built-in name and never narrows them.
    let hosts = [policy("alert", "", "/etc/hosts")];
    let widened = keep_names(hosts.iter());
    assert_eq!(
        bits(&widened).get("hosts"),
        Some(&(trace::KEEP_WRITE | name))
    );
    assert_eq!(bits(&widened).get("shadow"), Some(&name));
}

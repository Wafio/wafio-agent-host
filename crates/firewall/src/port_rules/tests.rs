//! Port rules: the golden cases, the order of a swap and what a failed batch leaves.

use serde::Deserialize;
use serde_json::{Value, json};
use wafio_host_bpf::fake::firewall_maps;
use wafio_host_golden::{Case, load};

use super::*;
use crate::test_support::{Watcher, now, policy_dump};

const CAPACITY: usize = 4096;

fn rule(port: u16, action: &str) -> PortPolicy {
    PortPolicy {
        port,
        proto: "tcp".to_owned(),
        direction: "ingress".to_owned(),
        action: action.to_owned(),
        ..PortPolicy::default()
    }
}

#[derive(Deserialize)]
struct Rule {
    now: Timestamp,
    rule: PortPolicy,
}

#[test]
fn golden_rules() {
    for case in load::<Vec<Case<Rule>>>("port_rules") {
        let rule = &case.input.rule;
        let actual = match rule.check() {
            Ok(()) => {
                let resolved = resolve(rule, case.input.now);
                let key = resolved.key;
                json!({
                    "key": { "port": key.port, "proto": key.proto, "direction": key.direction },
                    "action": resolved.action,
                    "expires_at": resolved.deadline,
                    "expired": resolved.expired,
                })
            }
            Err(finding) => json!({ "error": finding.detail }),
        };
        case.check(&actual);
    }
}

#[derive(Deserialize)]
struct Swap {
    live: Vec<PortPolicy>,
    desired: Vec<PortPolicy>,
}

fn written(write: &PortWrite) -> Value {
    match write {
        PortWrite::Put(rule) => json!({ "op": "add", "rule": rule }),
        PortWrite::Remove(key) => {
            let rule = PortPolicy {
                port: key.port,
                proto: rule_proto_name(key),
                direction: direction_name(key.direction).to_owned(),
                ..PortPolicy::default()
            };
            json!({ "op": "remove", "rule": rule })
        }
    }
}

#[test]
fn golden_swaps() {
    for case in load::<Vec<Case<Swap>>>("port_swap") {
        let actual = match plan(&case.input.live, &case.input.desired, CAPACITY) {
            Ok(writes) => json!({ "writes": writes.iter().map(written).collect::<Vec<_>>() }),
            Err(finding) => json!({ "error": finding.detail }),
        };
        case.check(&actual);
    }
}

/// The map holding `rules`.
fn holding(rules_held: &[PortPolicy]) -> FirewallMaps {
    let mut maps = firewall_maps();
    for rule in rules_held {
        put(&mut maps, rule, now()).unwrap();
    }
    maps
}

/// `port/proto/direction action` of every rule, sorted.
fn held(maps: &FirewallMaps) -> Vec<String> {
    let rules = rules(maps, now(), usize::MAX).unwrap();
    let mut held: Vec<String> = rules
        .iter()
        .map(|r| format!("{}/{}/{} {}", r.port, r.proto, r.direction, r.action))
        .collect();
    held.sort();
    held
}

fn swap(maps: &mut FirewallMaps, desired: &[PortPolicy]) -> Vec<PortWrite> {
    let live = rules(maps, now(), usize::MAX).unwrap();
    plan(&live, desired, CAPACITY).unwrap()
}

#[test]
fn a_rule_that_stays_and_a_deny_that_moves_are_covered_at_every_write() {
    let both = PortPolicy {
        proto: "any".to_owned(),
        direction: "both".to_owned(),
        ..rule(80, "drop")
    };
    let mut maps = holding(&[rule(22, "allow"), rule(80, "drop"), rule(9000, "allow")]);
    let desired = [
        rule(22, "allow"),
        both,
        rule(8080, "allow"),
        rule(6379, "log"),
    ];
    for write in swap(&mut maps, &desired) {
        execute(&mut maps, std::slice::from_ref(&write), now()).unwrap();
        let held = held(&maps);
        assert!(
            held.contains(&"22/tcp/ingress allow".to_owned()),
            "{write:?}"
        );
        assert!(held.iter().any(|r| r.starts_with("80/")), "{write:?}");
    }
    assert_eq!(
        held(&maps),
        [
            "22/tcp/ingress allow",
            "6379/tcp/ingress log",
            "80/any/both drop",
            "8080/tcp/ingress allow",
        ]
    );
}

#[test]
fn allows_are_written_first_and_stale_allows_removed_last() {
    let live = [rule(1000, "allow"), rule(2000, "drop")];
    let writes = plan(&live, &[rule(3000, "drop"), rule(4000, "allow")], CAPACITY).unwrap();
    assert_eq!(
        writes,
        [
            PortWrite::Put(rule(4000, "allow")),
            PortWrite::Put(rule(3000, "drop")),
            PortWrite::Remove(key_of(&rule(2000, "drop"))),
            PortWrite::Remove(key_of(&rule(1000, "allow"))),
        ]
    );
}

#[test]
fn a_failed_swap_keeps_the_stale_allows() {
    let mut maps = holding(&[rule(22, "allow"), rule(1000, "allow"), rule(2000, "drop")]);
    let writes = swap(&mut maps, &[rule(22, "allow"), rule(4000, "allow")]);
    let watcher = Watcher::default();
    watcher.watch(&mut maps);
    watcher.fail_after(1);
    assert!(execute(&mut maps, &writes, now()).is_err());
    let held = held(&maps);
    assert!(held.contains(&"22/tcp/ingress allow".to_owned()));
    assert!(held.contains(&"1000/tcp/ingress allow".to_owned()));
}

#[test]
fn a_full_table_is_refused_unless_the_stale_denies_make_room() {
    let full = |action: &str| -> Vec<PortPolicy> {
        (1..=CAPACITY as u16)
            .map(|port| rule(port, action))
            .collect()
    };
    let new = [rule(60000, "allow")];
    let refused = plan(&full("allow"), &new, CAPACITY).unwrap_err();
    assert_eq!(refused.code, GuardCode::IpListBatch);
    assert_eq!(
        refused.detail,
        "port policy batch not applied: port policy map would exceed 4096 rules"
    );
    let writes = plan(&full("drop"), &new, CAPACITY).unwrap();
    assert!(matches!(writes[0], PortWrite::Remove(_)));
    assert_eq!(writes.len(), CAPACITY + 1);
    assert!(plan(&full("allow"), &[rule(1, "drop")], CAPACITY).is_ok());
}

#[test]
fn a_batch_is_all_or_nothing() {
    let mut maps = holding(&[rule(22, "allow")]);
    let before = policy_dump(&maps);
    let watcher = Watcher::default();
    watcher.watch(&mut maps);
    let (drop_web, allow_tls) = (rule(80, "drop"), rule(443, "allow"));
    let (drop_ssh, allow_moved) = (rule(22, "drop"), rule(2222, "allow"));
    for (failing, batch_of) in [(0, [&drop_ssh, &allow_moved]), (1, [&drop_web, &allow_tls])] {
        watcher.fail_after(failing);
        let error = batch(&mut maps, &batch_of, now()).unwrap_err();
        assert!(
            error.starts_with("port policy batch not applied: rule "),
            "{error}"
        );
        assert_eq!(policy_dump(&maps), before);
    }
}

#[test]
fn a_batch_past_the_capacity_writes_nothing() {
    let full: Vec<PortPolicy> = (1..=CAPACITY as u16)
        .map(|port| rule(port, "drop"))
        .collect();
    let mut maps = holding(&full);
    let watcher = Watcher::default();
    watcher.watch(&mut maps);
    let new = rule(60000, "drop");
    let error = batch(&mut maps, &[&new], now()).unwrap_err();
    assert_eq!(
        error,
        "port policy batch not applied: port policy map would exceed 4096 rules"
    );
    assert!(watcher.log().is_empty());
    batch(&mut maps, &[&full[0]], now()).unwrap();
}

#[test]
fn the_last_rule_of_a_key_wins() {
    let rules = [rule(22, "drop"), rule(80, "drop"), rule(22, "allow")];
    assert_eq!(last_per_key(&rules), [&rules[1], &rules[2]]);
}

#[test]
fn a_rewrite_keeps_the_hits_and_a_lapsed_rule_empties_its_slot() {
    let mut maps = holding(&[rule(22, "allow")]);
    let key = key_of(&rule(22, "allow"));
    let mut value = maps.port_policy.get(&key).unwrap().unwrap();
    value.hit_count = 7;
    maps.port_policy.insert(&key, &value).unwrap();
    put(&mut maps, &rule(22, "drop"), now()).unwrap();
    assert_eq!(maps.port_policy.get(&key).unwrap().unwrap().hit_count, 7);

    let lapsed = PortPolicy {
        expires_at: "2000-01-01T00:00:00Z".to_owned(),
        ..rule(22, "drop")
    };
    put(&mut maps, &lapsed, now()).unwrap();
    assert_eq!(maps.port_policy.get(&key).unwrap(), None);
}

#[test]
fn a_listing_carries_whole_second_stamps() {
    let mut maps = firewall_maps();
    let timed = PortPolicy {
        ttl_ms: 90_500,
        ..rule(22, "allow")
    };
    put(&mut maps, &timed, now()).unwrap();
    let listed = &rules(&maps, now(), usize::MAX).unwrap()[0];
    assert_eq!(listed.added_at, "2026-01-01T00:00:00Z");
    assert_eq!(listed.expires_at, "2026-01-01T00:01:30Z");
    assert!(rules(&maps, now(), 0).unwrap().is_empty());
}

#[test]
fn map_values_read_back_as_the_names_of_the_policy() {
    for (value, enabled, ingress, egress) in [
        ((0, 0, 0), false, "allow", "allow"),
        ((1, 1, 0), true, "deny", "allow"),
        ((0, 0, 1), false, "allow", "deny"),
        ((7, 2, 2), true, "allow", "allow"),
    ] {
        let (on, default_ingress, default_egress) = value;
        let policy = policy_of(&abi::PortPolicyConfig {
            enabled: on,
            default_ingress,
            default_egress,
            other_protocols: 0,
        });
        assert_eq!(policy.enabled, enabled);
        assert_eq!(
            (
                policy.default_ingress.as_str(),
                policy.default_egress.as_str()
            ),
            (ingress, egress)
        );
    }
    for (action, name) in [
        (0, "allow"),
        (1, "drop"),
        (2, "log"),
        (3, "drop"),
        (99, "drop"),
    ] {
        assert_eq!(action_name(action), name);
    }
}

#[test]
fn an_ingress_deny_needs_the_egress_hook() {
    let deny = PortPolicyConfig {
        enabled: true,
        default_ingress: "deny".to_owned(),
        default_egress: "allow".to_owned(),
        ..PortPolicyConfig::default()
    };
    assert!(check_policy(&deny, false).is_err());
    assert!(check_policy(&deny, true).is_ok());
    let off = PortPolicyConfig {
        enabled: false,
        ..deny
    };
    assert!(check_policy(&off, false).is_ok());
}

#[test]
fn a_read_that_fails_leaves_no_part_of_a_batch() {
    let mut maps = holding(&[rule(22, "allow")]);
    let before = policy_dump(&maps);
    let watcher = Watcher::default();
    watcher.watch(&mut maps);
    let (allow_web, allow_tls) = (rule(80, "allow"), rule(443, "allow"));
    for failing in 0..4 {
        watcher.fail_read_after(failing);
        let error = batch(&mut maps, &[&allow_web, &allow_tls], now()).unwrap_err();
        assert!(error.starts_with(BATCH_REFUSED), "{error}");
        assert_eq!(policy_dump(&maps), before, "read {failing}");
    }
}

#[test]
fn a_rule_for_a_protocol_without_ports_goes_in_and_comes_back_by_its_name() {
    let mut maps = holding(&[]);
    for (proto, number, name) in [("gre", 47, "gre"), ("50", 50, "esp"), ("253", 253, "253")] {
        let rule = PortPolicy {
            port: 0,
            proto: proto.to_owned(),
            ..rule(0, "allow")
        };
        put(&mut maps, &rule, now()).unwrap();
        assert_eq!(key_of(&rule).proto, number);
        let held = rules(&maps, now(), 10).unwrap();
        assert!(held.iter().any(|held| held.port == 0 && held.proto == name));
    }
}

#[test]
fn the_choices_of_a_default_deny_share_one_field() {
    let mut maps = holding(&[]);
    let policy_with = PortPolicyConfig {
        enabled: true,
        default_ingress: "deny".to_owned(),
        default_egress: "deny".to_owned(),
        other_protocols_ingress: "deny".to_owned(),
        other_protocols_egress: "essential".to_owned(),
        control_plane_egress: "agents_only".to_owned(),
    };
    write_policy(&mut maps, &policy_with).unwrap();
    let value = maps.port_policy_config.get(&0).unwrap().unwrap();
    assert_eq!(value.other_protocols, 0x0001_0102);
    assert_eq!(policy(&maps).unwrap(), policy_with);
}

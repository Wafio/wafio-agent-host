//! What the policies make the kernel do besides its own rules: the ring of kill candidates, the names it keeps and
//! the BPF-LSM tables.

mod support;

use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;
use serde_json::{Value, json};
use support::{Host, Setup, policy};
use wafio_host_bpf::abi::{FNV64_OFFSET, FNV64_PRIME, TracePriorityCtl};
use wafio_host_golden::{Case, load};
use wafio_host_model::trace::{EVENT_KINDS, EnforcementPolicy, KeepNames};

fn hash(name: &str) -> u64 {
    name.bytes().fold(FNV64_OFFSET, |hash, byte| {
        (hash ^ u64::from(byte.to_ascii_lowercase())).wrapping_mul(FNV64_PRIME)
    })
}

/// Kind to the lowest level routed for it.
fn routes(host: &Host) -> BTreeMap<u32, u32> {
    (host.priority_rules.entries().into_iter())
        .filter(|(_, rule)| rule.enabled != 0)
        .map(|(kind, rule)| (kind, rule.min_severity))
        .collect()
}

fn open_keys(host: &Host) -> Vec<u64> {
    (host.priority_names.entries().into_iter())
        .map(|(key, _)| key)
        .collect()
}

#[derive(Deserialize)]
struct Input {
    policies: Option<Vec<EnforcementPolicy>>,
}

fn keep_names_added(host: &Host) -> Vec<Value> {
    let builtin: BTreeMap<_, _> = (KeepNames::builtin().iter())
        .map(|(name, bits)| (name.to_owned(), bits))
        .collect();
    let written: BTreeMap<_, _> = host.keep_names.entries().into_iter().collect();
    let mut added: Vec<(String, u8)> = (host.enforcer.keep_names().iter())
        .filter(|(name, bits)| builtin.get(*name) != Some(bits))
        .map(|(name, bits)| (name.to_owned(), bits))
        .collect();
    added.sort();
    added
        .iter()
        .map(|(name, bits)| {
            assert_eq!(written.get(&hash(name)), Some(bits), "{name} in the map");
            json!({"name": name, "flags": bits, "hash": hash(name)})
        })
        .collect()
}

fn tables(host: &Host) -> Value {
    let ctl = host.lsm.control();
    let policies = host.enforcer.status().lsm_policies;
    let slots: Vec<Value> = (host.lsm.slots.entries().into_iter())
        .take(policies.len())
        .map(|(_, slot)| {
            let [a, b, c, d] = slot.ip;
            let ports: Vec<u16> = slot.ports.into_iter().filter(|port| *port != 0).collect();
            json!({"policy_id": slot.policy_id, "flags": slot.flags, "uid": slot.uid,
                "ip": format!("{a}.{b}.{c}.{d}"), "ports": ports})
        })
        .collect();
    let names: Vec<Value> = (host.lsm.names.entries().into_iter())
        .map(|(key, mask)| {
            let text = String::from_utf8_lossy(&key);
            json!({"key": text.trim_end_matches('\0'), "slots": mask})
        })
        .collect();
    let mut paths: Vec<(String, u64)> = (host.lsm.paths.entries().into_iter())
        .map(|(key, mask)| {
            let len = usize::try_from(key.prefixlen / 8).unwrap();
            (String::from_utf8_lossy(&key.data[..len]).into_owned(), mask)
        })
        .collect();
    paths.sort();
    let paths: Vec<Value> = paths
        .into_iter()
        .map(|(key, mask)| json!({"key": key, "slots": mask}))
        .collect();
    json!({"enabled": ctl.enabled != 0, "hook_mask": ctl.hook_mask, "need_name": ctl.need_name,
        "need_path": ctl.need_path, "need_extra": ctl.need_extra, "slots": slots, "names": names,
        "paths": paths, "policies": policies})
}

#[tokio::test]
async fn the_kill_routes_are_written_as_recorded() {
    for case in load::<Vec<Case<Input>>>("kill_routes") {
        let setup = Setup {
            lsm: true,
            ..Setup::default()
        };
        let host = setup.start().await;
        host.replace(case.input.policies.clone().unwrap_or_default());

        let types: Vec<Value> = (routes(&host).into_iter())
            .map(|(kind, level)| json!({"type": kind, "min_severity": level}))
            .collect();
        // The map holds only hashes, so they are compared first and the recorded names then stand for them.
        let recorded = case.expected()["open_names"].clone();
        let hashes: BTreeSet<u64> = (recorded.as_array().into_iter().flatten())
            .filter_map(|entry| entry["hash"].as_u64())
            .collect();
        let written: BTreeSet<u64> = open_keys(&host).into_iter().collect();
        assert_eq!(written, hashes, "{}: open names", case.name);
        case.check(&json!({"types": types, "open_names": recorded,
            "keep_names_added": keep_names_added(&host), "lsm": tables(&host)}));
    }
}

#[tokio::test]
async fn the_routes_follow_each_change_of_the_policies() {
    let host = support::host().await;
    assert_eq!(routes(&host), BTreeMap::new());
    let attached = |open_names| TracePriorityCtl {
        attached: 1,
        open_names,
    };
    assert_eq!(host.priority_ctl.entries(), [(0, attached(0))]);
    assert!(!host.keep_names.entries().is_empty(), "built-in names");

    let shadow = EnforcementPolicy {
        event_types: vec!["openat".into()],
        min_severity: "high".into(),
        match_filename: "/etc/shadow".into(),
        ..policy(1, "kill")
    };
    host.replace(vec![shadow.clone()]);
    assert_eq!(routes(&host), BTreeMap::from([(3, 3)]));
    assert_eq!(open_keys(&host), [hash("shadow")]);
    assert_eq!(host.priority_ctl.entries(), [(0, attached(1))]);

    host.replace(vec![EnforcementPolicy {
        action: "alert".into(),
        ..shadow
    }]);
    assert_eq!(routes(&host), BTreeMap::new());
    assert!(open_keys(&host).is_empty());

    host.replace(vec![EnforcementPolicy {
        event_types: vec!["ptrace".into()],
        ..policy(9, "kill")
    }]);
    assert_eq!(routes(&host), BTreeMap::from([(15, 0)]));
    host.replace(Vec::new());
    assert_eq!(routes(&host), BTreeMap::new());
}

#[tokio::test]
async fn every_type_is_routed_for_a_kill_without_types_and_only_kills_are() {
    let host = support::host().await;
    let xmrig = EnforcementPolicy {
        match_comm: "xmrig".into(),
        ..policy(1, "kill")
    };
    host.replace(vec![xmrig]);
    let all: BTreeMap<u32, u32> = EVENT_KINDS.iter().map(|kind| (kind.id, 0)).collect();
    assert_eq!(routes(&host), all);

    let others = ["alert", "simulate", "block", "monitor"];
    let mut policies: Vec<_> = (1..).zip(others).map(|(id, a)| policy(id, a)).collect();
    policies.push(EnforcementPolicy {
        enabled: false,
        ..policy(9, "kill")
    });
    host.replace(policies);
    assert_eq!(routes(&host), BTreeMap::new());
}

#[tokio::test]
async fn without_a_reader_of_the_ring_only_the_kept_names_are_written() {
    let setup = Setup {
        priority_ring: false,
        ..Setup::default()
    };
    let host = setup.start().await;
    host.replace(vec![policy(1, "kill")]);
    assert_eq!(routes(&host), BTreeMap::new());
    assert_eq!(
        host.priority_ctl.entries()[0].1,
        TracePriorityCtl::default()
    );
    assert!(!host.keep_names.entries().is_empty());
}

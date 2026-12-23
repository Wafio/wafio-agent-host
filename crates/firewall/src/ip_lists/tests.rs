//! The list replacement: the golden cases, the order of the writes and what a failed one leaves.

use std::collections::BTreeMap;

use serde::Deserialize;
use serde_json::{Value, json};
use wafio_host_bpf::{
    Map,
    fake::{FakeMap, firewall_maps},
};
use wafio_host_golden::{Case, load};
use wafio_host_model::firewall::check_nesting;

use super::*;
use crate::{
    clock::whole_seconds,
    test_support::{Watcher, now, policy_dump},
};

#[derive(Default, Deserialize)]
struct Lists {
    allow: Option<Vec<AllowlistEntry>>,
    block: Option<Vec<BlocklistEntry>>,
    egress: Option<Vec<BlocklistEntry>>,
}

impl Lists {
    fn desired(&self) -> Desired<'_> {
        Desired {
            allow: self.allow.as_deref(),
            block: self.block.as_deref(),
            egress: self.egress.as_deref(),
        }
    }

    fn live(&self) -> Live {
        let held = |entry: &str, deadline, ports: &[PortScope]| {
            let held = Held {
                deadline,
                ports: ports.to_vec(),
                hits: 0,
            };
            (IpPrefix::cover(entry).unwrap()[0], held)
        };
        let blocks = |list: &Option<Vec<BlocklistEntry>>| {
            list.iter()
                .flatten()
                .map(|entry| held(&entry.ip, entry.expires_at, &[]))
                .collect()
        };
        Live {
            allow: self
                .allow
                .iter()
                .flatten()
                .map(|entry| held(&entry.ip, entry.expires_at, &entry.ports))
                .collect(),
            block: blocks(&self.block),
            egress: blocks(&self.egress),
        }
    }
}

#[derive(Deserialize)]
struct Swap {
    now: Timestamp,
    live: Lists,
    desired: Lists,
}

/// Runs of writes of one kind to one list; their order inside a run is free.
fn groups(writes: &[Write]) -> Value {
    let mut groups: Vec<(&str, &str, Vec<Value>)> = Vec::new();
    for write in writes {
        let (op, side, key) = match write {
            Write::Put {
                side,
                prefix,
                deadline,
                ports,
                ..
            } => {
                let mut key = json!({ "key": prefix.to_string() });
                if let Some(at) = deadline {
                    key["expires_at"] = json!(whole_seconds(*at));
                }
                if !ports.is_empty() {
                    key["ports"] = json!(ports);
                }
                ("put", side, key)
            }
            Write::Remove { side, prefix } => ("del", side, json!({ "key": prefix.to_string() })),
        };
        let list = match side.list() {
            List::Allow => "allow",
            List::Block => "block",
            List::Egress => "egress",
        };
        if groups
            .last()
            .is_none_or(|last| (last.0, last.1) != (op, list))
        {
            groups.push((op, list, Vec::new()));
        }
        groups.last_mut().unwrap().2.push(key);
    }
    let groups: Vec<Value> = groups
        .into_iter()
        .map(|(op, list, mut keys)| {
            keys.sort_by(|a, b| a["key"].as_str().cmp(&b["key"].as_str()));
            json!({ "op": op, "list": list, "keys": keys })
        })
        .collect();
    json!({ "groups": groups })
}

#[test]
fn golden_replacements() {
    for case in load::<Vec<Case<Swap>>>("ip_lists") {
        let mut maps = firewall_maps();
        let desired = case.input.desired.desired();
        let live = case.input.live.live();
        let capacity = |side: Side| side.capacity(&mut maps);
        let actual = match plan(&desired, &live, capacity, case.input.now) {
            Ok(writes) => groups(&writes),
            Err(finding) => json!({ "error": finding.detail }),
        };
        case.check(&actual);
    }
}

#[derive(Deserialize)]
struct Capacity {
    now: Timestamp,
    allow: bool,
    capacity: u32,
    live: BTreeMap<String, Option<Timestamp>>,
    desired: BTreeMap<String, Option<Timestamp>>,
}

#[test]
fn golden_capacity() {
    let keys = |entries: &BTreeMap<String, Option<Timestamp>>| -> Keys {
        entries
            .iter()
            .map(|(key, &deadline)| (IpPrefix::cover(key).unwrap()[0], deadline))
            .collect()
    };
    for case in load::<Vec<Case<Capacity>>>("list_capacity") {
        let input = &case.input;
        let held: Vec<(IpPrefix, Held)> = keys(&input.live)
            .into_iter()
            .map(|(prefix, deadline)| {
                let held = Held {
                    deadline,
                    ..Held::default()
                };
                (prefix, held)
            })
            .collect();
        let held = held.iter().map(|(prefix, held)| (*prefix, held)).collect();
        let side = if input.allow {
            Side::AllowV4
        } else {
            Side::BlockV4
        };
        let shed = room(
            side,
            input.capacity,
            &held,
            &keys(&input.desired),
            input.now,
        );
        let actual = match shed {
            Ok(shed) => {
                json!({ "stale_first": shed.stale_first, "lapsed_first": shed.lapsed_first })
            }
            Err(finding) => json!({ "error": finding.detail }),
        };
        case.check(&actual);
    }
}

#[derive(Deserialize)]
struct Nested {
    now: Timestamp,
    allow: Vec<AllowlistEntry>,
    block: Vec<BlocklistEntry>,
}

#[test]
fn golden_nesting() {
    for case in load::<Vec<Case<Nested>>>("list_nesting") {
        let checked = check_nesting(&case.input.allow, &case.input.block, case.input.now);
        let error = checked.err().map(|finding| finding.detail);
        let error = error.as_deref().unwrap_or_default();
        let error = error.split(':').next().unwrap_or_default();
        case.check(&json!({ "error": error }));
    }
}

fn blocks(entries: &[&str]) -> Vec<BlocklistEntry> {
    entries
        .iter()
        .map(|&ip| BlocklistEntry {
            ip: ip.to_owned(),
            ..BlocklistEntry::default()
        })
        .collect()
}

fn allows(entries: &[&str]) -> Vec<AllowlistEntry> {
    entries
        .iter()
        .map(|&ip| AllowlistEntry {
            ip: ip.to_owned(),
            ..AllowlistEntry::default()
        })
        .collect()
}

fn writes(maps: &mut FirewallMaps, lists: &Lists) -> Vec<Write> {
    let desired = lists.desired();
    let live = live(maps, &desired, now()).unwrap();
    plan(&desired, &live, |side| side.capacity(maps), now().wall).unwrap()
}

fn listed(maps: &mut FirewallMaps, list: List) -> Vec<String> {
    let entries = list_maps::entries(maps, list).unwrap();
    let mut listed: Vec<String> = entries.iter().map(|e| e.prefix.to_string()).collect();
    listed.sort();
    listed
}

fn previous() -> Lists {
    Lists {
        allow: Some(allows(&["203.0.113.7", "198.51.100.9"])),
        block: Some(blocks(&["0.0.0.0/0", "192.0.2.66", "192.0.2.67"])),
        egress: Some(blocks(&["198.18.0.1"])),
    }
}

/// The administrator moves from 198.51.100.9 to 198.51.100.10 under a wildcard block.
fn next() -> Lists {
    Lists {
        allow: Some(allows(&["203.0.113.7", "198.51.100.10"])),
        block: Some(blocks(&["0.0.0.0/0", "192.0.2.66", "192.0.2.70"])),
        egress: Some(blocks(&["198.18.0.1"])),
    }
}

fn seeded(lists: &Lists) -> FirewallMaps {
    let mut maps = firewall_maps();
    let seed = writes(&mut maps, lists);
    execute(&mut maps, &seed, now()).unwrap();
    maps
}

#[test]
fn an_entry_that_stays_is_listed_at_every_write_and_the_old_admin_goes_last() {
    let mut maps = seeded(&previous());
    let swap = writes(&mut maps, &next());
    for write in &swap {
        execute(&mut maps, std::slice::from_ref(write), now()).unwrap();
        let allow = listed(&mut maps, List::Allow);
        assert!(allow.contains(&"203.0.113.7".to_owned()), "{write:?}");
        assert!(
            allow.contains(&"198.51.100.9".to_owned())
                || allow.contains(&"198.51.100.10".to_owned()),
            "{write:?}"
        );
        let block = listed(&mut maps, List::Block);
        assert!(block.contains(&"0.0.0.0/0".to_owned()), "{write:?}");
        assert!(block.contains(&"192.0.2.66".to_owned()), "{write:?}");
    }
    assert_eq!(
        swap.len(),
        4,
        "unchanged entries are not rewritten: {swap:?}"
    );
    assert!(matches!(
        swap.last(),
        Some(Write::Remove {
            side: Side::AllowV4,
            ..
        })
    ));
    assert_eq!(
        listed(&mut maps, List::Allow),
        ["198.51.100.10", "203.0.113.7"]
    );
    assert_eq!(
        listed(&mut maps, List::Block),
        ["0.0.0.0/0", "192.0.2.66", "192.0.2.70"]
    );
}

#[test]
fn a_write_that_fails_leaves_every_entry_the_maps_had() {
    let total = writes(&mut seeded(&previous()), &next()).len();
    for failing in 0..total {
        let mut maps = seeded(&previous());
        let swap = writes(&mut maps, &next());
        let watcher = Watcher::default();
        watcher.watch(&mut maps);
        watcher.fail_after(failing);
        assert!(execute(&mut maps, &swap, now()).is_err());
        let allow = listed(&mut maps, List::Allow);
        let block = listed(&mut maps, List::Block);
        assert!(allow.contains(&"203.0.113.7".to_owned()));
        // Only the last write takes the old admin address out, after every other one succeeded.
        assert!(allow.contains(&"198.51.100.9".to_owned()));
        assert!(block.contains(&"0.0.0.0/0".to_owned()));
        assert!(block.contains(&"192.0.2.66".to_owned()));
    }
}

#[test]
fn a_desired_list_past_its_limit_is_refused_before_the_maps_are_read() {
    let entries: Vec<String> = (0..=ALLOW_LIMIT)
        .map(|at| format!("10.{}.{}.1", at / 250, at % 250))
        .collect();
    let lists = Lists {
        allow: Some(allows(
            &entries.iter().map(String::as_str).collect::<Vec<_>>(),
        )),
        ..Lists::default()
    };
    let refused = plan(&lists.desired(), &Live::default(), |_| u32::MAX, now().wall);
    let finding = refused.unwrap_err();
    assert_eq!(finding.code, GuardCode::IpListFull);
    assert_eq!(
        finding.detail,
        "IP list exceeds map capacity: more than 10000 entries"
    );
}

#[test]
fn lapsed_entries_make_room_in_a_full_allowlist_before_anything_is_added() {
    let lapsed = Some("2000-01-01T00:00:00Z".parse().unwrap());
    let held = |deadline| Held {
        deadline,
        ..Held::default()
    };
    let prefix = |text: &str| IpPrefix::cover(text).unwrap()[0];
    let new = Lists {
        allow: Some(allows(&["198.51.100.7"])),
        ..Lists::default()
    };
    let mut live = Live {
        allow: [prefix("10.0.0.1"), prefix("10.0.0.2")]
            .map(|key| (key, held(lapsed)))
            .into(),
        ..Live::default()
    };
    let writes = plan(&new.desired(), &live, |_| 2, now().wall).unwrap();
    assert!(matches!(
        writes[..],
        [
            Write::Remove { .. },
            Write::Remove { .. },
            Write::Put { .. }
        ]
    ));

    live.allow = [prefix("10.0.0.1"), prefix("10.0.0.2")]
        .map(|key| (key, held(None)))
        .into();
    let finding = plan(&new.desired(), &live, |_| 2, now().wall).unwrap_err();
    assert_eq!(finding.code, GuardCode::IpListBatch);
    assert_eq!(
        finding.detail,
        "IP list update not applied: the allowlist (IPv4) holds 2 entries (2 stale, 0 lapsed) and needs room for 1 \
         new ones (capacity 2)"
    );
}

#[test]
fn egress_prefixes_need_the_subnet_maps() {
    let mut maps = firewall_maps();
    maps.egress_subnet4 = None;
    let prefixes = Lists {
        egress: Some(blocks(&["10.0.0.0/24"])),
        ..Lists::default()
    };
    let live = live(&mut maps, &prefixes.desired(), now()).unwrap();
    let capacity = |side: Side| side.capacity(&mut maps);
    let finding = plan(&prefixes.desired(), &live, capacity, now().wall).unwrap_err();
    assert_eq!(finding.code, GuardCode::DataplaneOutdated);
    assert_eq!(finding.detail, "egress subnet map not loaded");

    let single = Lists {
        egress: Some(blocks(&["203.0.113.5"])),
        ..Lists::default()
    };
    let swap = writes(&mut maps, &single);
    execute(&mut maps, &swap, now()).unwrap();
    assert_eq!(listed(&mut maps, List::Egress), ["203.0.113.5"]);
}

#[test]
fn a_rewrite_keeps_the_hit_counter_of_its_prefix() {
    let block4 = FakeMap::new(16);
    let mut maps = seeded(&Lists {
        block: Some(blocks(&["192.0.2.66"])),
        ..Lists::default()
    });
    let held = maps.block4.as_ref().unwrap();
    held.for_each(&mut |key, value| {
        let mut value = *value;
        value.hit_count = 9;
        block4.clone().insert(key, &value).unwrap();
    })
    .unwrap();
    maps.block4 = Some(block4.boxed());

    let mut timed = blocks(&["192.0.2.66"]);
    timed[0].expires_at = Some("2100-01-01T00:00:00Z".parse().unwrap());
    let swap = writes(
        &mut maps,
        &Lists {
            block: Some(timed),
            ..Lists::default()
        },
    );
    execute(&mut maps, &swap, now()).unwrap();
    let value = block4.entries()[0].1;
    assert_eq!(value.hit_count, 9);
    assert_ne!(value.expires_ns, 0);
}

#[test]
fn a_live_value_that_allows_nothing_is_rewritten_for_a_full_entry() {
    let lists = Lists {
        allow: Some(allows(&["198.51.100.7"])),
        ..Lists::default()
    };
    let mut maps = seeded(&lists);
    let before = policy_dump(&maps);
    let allow4 = maps.allow4.as_mut().unwrap();
    let mut entries = Vec::new();
    allow4
        .for_each(&mut |key, value| entries.push((*key, *value)))
        .unwrap();
    let (key, mut value) = entries[0];
    value.flags = 0;
    allow4.insert(&key, &value).unwrap();
    assert_ne!(policy_dump(&maps), before);

    let swap = writes(&mut maps, &lists);
    assert!(matches!(swap[..], [Write::Put { .. }]), "{swap:?}");
    execute(&mut maps, &swap, now()).unwrap();
    assert_eq!(policy_dump(&maps), before);
}

#[test]
fn a_failed_write_names_its_list_and_prefix() {
    let one = Lists {
        block: Some(blocks(&["192.0.2.1"])),
        ..Lists::default()
    };
    let none = Lists {
        block: Some(Vec::new()),
        ..Lists::default()
    };
    for (mut maps, next) in [(firewall_maps(), &one), (seeded(&one), &none)] {
        let swap = writes(&mut maps, next);
        let watcher = Watcher::default();
        watcher.watch(&mut maps);
        watcher.fail_after(0);
        let (side, error) = execute(&mut maps, &swap, now()).unwrap_err();
        assert_eq!(side, Side::BlockV4);
        let message = error.to_string();
        assert!(message.starts_with("blocklist 192.0.2.1: "), "{message}");
    }
}

#[test]
fn an_entry_that_vanished_meanwhile_is_not_an_error() {
    let mut maps = firewall_maps();
    let remove = Write::Remove {
        side: Side::BlockV4,
        prefix: IpPrefix::cover("192.0.2.1").unwrap()[0],
    };
    execute(&mut maps, &[remove], now()).unwrap();
}

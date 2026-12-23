use proptest::prelude::*;
use serde_json::{Value, json};
use wafio_host_golden::{assert_matches, load};
use wafio_host_model::trace::TraceEvent;

use super::*;
use crate::{ForwardFilter, parse_kill_chains, test_events::event};

const BASE_NANOS: i64 = 1_767_323_045_000_000_000;

#[test]
fn follows_the_golden_sequences() {
    for sequence in load::<Vec<Value>>("kill_chains") {
        let name = sequence["name"].as_str().expect("name");
        let message = sequence["message"].as_str().expect("message");
        let chains = parse_kill_chains(message.as_bytes()).expect(name).chains;
        let mut tracker = ChainTracker::new(chains);
        for step in sequence["events"].as_array().expect("events") {
            let mut event = event(&step["event"]);
            let after = step["at_ms"].as_i64().expect("at_ms") * 1_000_000;
            event.timestamp = Timestamp::from_unix_nanos(BASE_NANOS + after);
            let moves = match ForwardFilter::default().correlation_view(&event) {
                Some(view) => tracker.advance(&view),
                None => Vec::new(),
            };
            let actual: Vec<Value> = moves
                .iter()
                .map(|moved| {
                    let chain = &tracker.chains[moved.chain];
                    json!({
                        "rule_id": chain.id(),
                        "stage": moved.stage,
                        "stages": chain.stage_count(),
                        "completed": moved.stage + 1 == chain.stage_count(),
                    })
                })
                .collect();
            assert_matches(name, &step["expected_steps"], &actual);
        }
    }
}

/// A chain of the named events, each within a minute of the one before.
fn chain(id: &str, entity: &str, names: &[&str]) -> KillChain {
    let stages: Vec<Value> = names
        .iter()
        .map(|name| {
            json!({
                "within": 60_000_000_000_u64,
                "conditions": [{"field": "event_name", "op": "eq", "value": name}],
            })
        })
        .collect();
    let message = json!({"rules": [{
        "id": id, "name": format!("Chain {id}"), "entity": entity, "action": "kill",
        "max_span": 300_000_000_000_u64, "stages": stages,
    }]});
    let mut parsed = parse_kill_chains(message.to_string().as_bytes()).expect("a message");
    parsed.chains.pop().expect("a chain")
}

fn at(name: &'static str, seconds: i64) -> TraceEvent {
    TraceEvent {
        name,
        pid: 4242,
        process_start_ns: 123_450_000_000,
        cgroup_id: 77,
        timestamp: Timestamp::from_unix_nanos(BASE_NANOS + seconds * 1_000_000_000),
        ..TraceEvent::default()
    }
}

fn observe(tracker: &mut ChainTracker, event: &TraceEvent) -> Vec<ChainStep> {
    tracker.observe(&ChainEvent::unclassified(event))
}

const PROCESS: Entity = Entity::Process {
    pid: 4242,
    start_ns: 123_450_000_000,
};

fn key(chain: &str, entity: Entity) -> EntityKey {
    EntityKey {
        chain_id: chain.to_owned(),
        entity,
    }
}

#[test]
fn a_chain_arms_its_last_step_and_completes_once() {
    let mut tracker =
        ChainTracker::new(vec![chain("k", "process", &["openat", "chmod", "execve"])]);
    assert_eq!(
        observe(&mut tracker, &at("openat", 0)),
        [ChainStep::Disarm(key("k", PROCESS))]
    );
    assert_eq!(
        observe(&mut tracker, &at("chmod", 1)),
        [ChainStep::Arm(ArmRequest {
            key: key("k", PROCESS),
            event_names: vec!["execve".to_owned()],
            public_only: false,
            within: Duration::from_secs(60),
        })]
    );
    assert_eq!(
        observe(&mut tracker, &at("execve", 2)),
        [ChainStep::Complete(Completion {
            key: key("k", PROCESS),
            label: "Chain k".to_owned(),
        })]
    );
    // It cannot start again for one span, and can after it.
    assert_eq!(observe(&mut tracker, &at("openat", 301)), []);
    assert_eq!(observe(&mut tracker, &at("openat", 302)).len(), 1);
}

#[test]
fn a_chain_that_starts_over_takes_its_arm_away() {
    let mut tracker =
        ChainTracker::new(vec![chain("k", "process", &["openat", "chmod", "execve"])]);
    observe(&mut tracker, &at("openat", 0));
    observe(&mut tracker, &at("chmod", 1));
    assert_eq!(
        observe(&mut tracker, &at("openat", 2)),
        [ChainStep::Disarm(key("k", PROCESS))]
    );
}

#[test]
fn what_the_kernel_cannot_hold_is_not_armed() {
    let root_cgroup = TraceEvent {
        cgroup_id: 1,
        ..at("openat", 0)
    };
    let init = TraceEvent {
        pid: 1,
        ..at("openat", 0)
    };
    let unknown_start = TraceEvent {
        process_start_ns: 0,
        ..at("openat", 0)
    };
    for (entity, event) in [
        ("cgroup", root_cgroup),
        ("process", init),
        ("process", unknown_start),
    ] {
        let mut tracker = ChainTracker::new(vec![chain("k", entity, &["openat", "connect"])]);
        let steps = observe(&mut tracker, &event);
        assert!(matches!(steps[..], [ChainStep::Disarm(_)]), "{steps:?}");
    }
}

#[test]
fn an_arm_needs_the_process_to_meet_the_conditions_on_it() {
    let message = json!({"rules": [{
        "id": "c", "name": "Chain", "entity": "process", "action": "kill", "max_span": 300_000_000_000_u64,
        "stages": [
            {"conditions": [{"field": "event_name", "op": "eq", "value": "openat"}]},
            {"within": 60_000_000_000_u64, "conditions": [
                {"field": "event_name", "op": "eq", "value": "execve"},
                {"field": "parent_comm", "op": "eq", "value": "nginx"},
            ]},
        ],
    }]});
    let chains = parse_kill_chains(message.to_string().as_bytes())
        .expect("a message")
        .chains;
    let mut tracker = ChainTracker::new(chains);
    let steps = observe(&mut tracker, &at("openat", 0));
    assert!(matches!(steps[..], [ChainStep::Disarm(_)]));
    let child = TraceEvent {
        parent_comm: "nginx".into(),
        ..at("openat", 1)
    };
    let steps = observe(&mut tracker, &child);
    assert!(matches!(steps[..], [ChainStep::Arm(_)]));
}

#[test]
fn a_step_older_than_the_one_before_does_not_continue() {
    let mut tracker =
        ChainTracker::new(vec![chain("k", "process", &["openat", "chmod", "execve"])]);
    observe(&mut tracker, &at("openat", 10));
    assert_eq!(observe(&mut tracker, &at("chmod", 9)), []);
}

#[test]
fn stale_progress_is_swept() {
    let mut tracker = ChainTracker::new(vec![chain("k", "process", &["openat", "chmod"])]);
    observe(&mut tracker, &at("openat", 0));
    observe(&mut tracker, &at("exit", 900));
    assert_eq!(tracker.progress[0].len(), 1);
    observe(&mut tracker, &at("exit", 961));
    assert_eq!(tracker.progress[0].len(), 0);
}

/// An `openat` by `pid`, `pid` milliseconds in.
fn start_by(pid: u32) -> TraceEvent {
    TraceEvent {
        pid,
        timestamp: Timestamp::from_unix_nanos(BASE_NANOS + i64::from(pid) * 1_000_000),
        ..at("openat", 0)
    }
}

fn process(pid: u32) -> Entity {
    Entity::Process {
        pid,
        start_ns: 123_450_000_000,
    }
}

#[test]
fn a_flood_of_first_steps_leaves_a_chain_that_is_further_along() {
    let mut tracker =
        ChainTracker::new(vec![chain("k", "process", &["openat", "chmod", "execve"])]);
    tracker.limits.per_chain = 64;
    observe(&mut tracker, &at("openat", 0));
    observe(&mut tracker, &at("chmod", 1));
    for pid in 10..1000 {
        observe(&mut tracker, &start_by(pid));
        assert!(tracker.progress[0].len() <= 64);
        assert!(tracker.progress[0].contains_key(&process(pid)));
    }
    assert!(tracker.evicted() > 0);
    assert!(matches!(
        observe(&mut tracker, &at("execve", 2))[..],
        [ChainStep::Complete(_)]
    ));
}

#[test]
fn a_flood_does_not_choose_which_first_step_is_forgotten() {
    // The victim is the oldest each time. One round drops an eighth, so it survives most of them.
    let survived = (0..32).filter(|_| {
        let mut tracker = ChainTracker::new(vec![chain("k", "process", &["openat", "chmod"])]);
        tracker.limits.per_chain = 64;
        for pid in 0..65 {
            observe(&mut tracker, &start_by(pid));
        }
        assert_eq!(tracker.evicted(), 9);
        tracker.progress[0].contains_key(&process(0))
    });
    assert!(survived.count() > 0);
}

#[test]
fn a_full_table_of_one_instant_stays_within_its_limit() {
    let mut tracker = ChainTracker::new(vec![chain("k", "process", &["openat", "chmod"])]);
    tracker.limits.per_chain = 64;
    for pid in 0..1000 {
        let event = TraceEvent {
            pid,
            ..at("openat", 0)
        };
        observe(&mut tracker, &event);
        assert!(tracker.progress[0].len() <= 64);
    }
}

#[test]
fn a_tracked_entity_starts_over_in_a_full_table_without_an_eviction() {
    let mut tracker = ChainTracker::new(vec![chain("k", "process", &["openat", "chmod"])]);
    tracker.limits.per_chain = 8;
    for pid in 0..8 {
        observe(&mut tracker, &start_by(pid));
    }
    observe(&mut tracker, &start_by(3));
    assert_eq!((tracker.progress[0].len(), tracker.evicted()), (8, 0));
}

#[test]
fn the_total_limit_spares_what_the_event_moved() {
    let mut tracker = ChainTracker::new(vec![
        chain("a", "process", &["openat", "chmod"]),
        chain("b", "process", &["openat", "execve"]),
    ]);
    tracker.limits.total = 16;
    for pid in 0..500 {
        observe(&mut tracker, &start_by(pid));
        let tracked: usize = tracker.progress.iter().map(HashMap::len).sum();
        assert!(tracked <= 16, "{tracked}");
        assert!(
            tracker
                .progress
                .iter()
                .all(|open| open.contains_key(&process(pid)))
        );
    }
}

const NAMES: [&str; 8] = [
    "openat", "chmod", "execve", "connect", "unlink", "rename", "chown", "socket",
];

fn capacity(tracker: &ChainTracker) -> usize {
    tracker.progress.iter().map(HashMap::capacity).sum()
}

/// One chain for each of [`NAMES`], each flooded in turn, `apart` seconds after the one before.
fn floods(apart: i64) -> ChainTracker {
    let chains = NAMES.map(|name| chain(name, "process", &[name, "exit"]));
    let mut tracker = ChainTracker::new(chains.into());
    tracker.limits = Limits {
        per_chain: 4096,
        total: 4096,
    };
    for (round, name) in (0..).zip(NAMES) {
        for pid in 0..4096 {
            let event = TraceEvent {
                pid,
                ..at(name, round * apart)
            };
            observe(&mut tracker, &event);
        }
    }
    tracker
}

#[test]
fn the_memory_of_a_flood_is_given_back() {
    // All at once, so the total limit moves the room from chain to chain.
    let mut tracker = floods(0);
    let tracked: usize = tracker.progress.iter().map(HashMap::len).sum();
    assert!(capacity(&tracker) <= 4 * tracked, "{}", capacity(&tracker));
    observe(&mut tracker, &at("openat", 3600));
    assert!(capacity(&tracker) <= 8, "{}", capacity(&tracker));
    // Far enough apart that a sweep empties each chain before the next flood.
    let tracker = floods(3600);
    assert!(capacity(&tracker) <= 2 * 4096, "{}", capacity(&tracker));
}

proptest! {
    #[test]
    fn the_tracker_stays_within_its_limits(
        events in prop::collection::vec((0u32..400, 0usize..3, 0i64..2000), 1..600),
    ) {
        let names = ["openat", "chmod", "execve"];
        let mut tracker = ChainTracker::new(vec![
            chain("a", "process", &names),
            chain("b", "process", &["openat", "execve"]),
            chain("c", "cgroup", &["chmod", "openat"]),
        ]);
        tracker.limits = Limits { per_chain: 50, total: 90 };
        for (pid, name, seconds) in events {
            let event = TraceEvent {
                pid,
                cgroup_id: u64::from(pid),
                ..at(names[name], seconds)
            };
            let steps = observe(&mut tracker, &event);
            prop_assert!(steps.len() <= tracker.chains.len());
            prop_assert!(tracker.progress.iter().all(|open| open.len() <= 50));
            // One event adds at most one entity to each chain before the total is held.
            let tracked: usize = tracker.progress.iter().map(HashMap::len).sum();
            prop_assert!(tracked <= 90 + tracker.chains.len(), "{}", tracked);
        }
    }
}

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

#[test]
fn the_newest_entities_stay_when_a_chain_is_full() {
    let mut tracker = ChainTracker::new(vec![chain("k", "process", &["openat", "chmod"])]);
    tracker.limits.per_chain = 64;
    for pid in 0..4096 {
        let event = TraceEvent {
            pid,
            timestamp: Timestamp::from_unix_nanos(BASE_NANOS + i64::from(pid)),
            ..at("openat", 0)
        };
        observe(&mut tracker, &event);
        assert!(tracker.progress[0].len() <= 64);
    }
    let last = Entity::Process {
        pid: 4095,
        start_ns: 123_450_000_000,
    };
    assert!(tracker.progress[0].contains_key(&last));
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

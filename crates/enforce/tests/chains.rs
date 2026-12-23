//! Kill chains: the arm of a last step, and the kill when a chain completes.

mod support;

use std::thread;
use std::time::Duration;

use support::{Host, PID, START_NS, Setup, event, host, now_ns, policy};
use wafio_host_bpf::Map;
use wafio_host_bpf::abi::{LSM_ARM_PUBLIC, LSM_HOOK_CONNECT, LSM_HOOK_EXEC, LsmArm};
use wafio_host_enforce::KillOutcome;
use wafio_host_model::Timestamp;
use wafio_host_model::trace::{Action, EnforcementMode, Severity, SignalOutcome, TraceEvent};
use wafio_host_trace_rules::{ArmRequest, ChainStep, Completion, Entity, EntityKey};

const PROCESS: Entity = Entity::Process {
    pid: PID,
    start_ns: START_NS,
};
const START_TICKS: u64 = START_NS / 10_000_000;
const EXEC: u64 = 1 << LSM_HOOK_EXEC;
const CONNECT: u64 = 1 << LSM_HOOK_CONNECT;

async fn armable(setup: Setup) -> Host {
    Setup { lsm: true, ..setup }.start().await
}

fn key(chain: &str, entity: Entity) -> EntityKey {
    EntityKey {
        chain_id: chain.into(),
        entity,
    }
}

fn arm(chain: &str, entity: Entity, names: &[&str], public_only: bool) -> ChainStep {
    arm_for(Duration::from_secs(60), chain, entity, names, public_only)
}

fn arm_for(
    within: Duration,
    chain: &str,
    entity: Entity,
    names: &[&str],
    public_only: bool,
) -> ChainStep {
    ChainStep::Arm(ArmRequest {
        key: key(chain, entity),
        event_names: names.iter().map(|name| (*name).to_owned()).collect(),
        public_only,
        within,
    })
}

fn complete(chain: &str, label: &str) -> ChainStep {
    ChainStep::Complete(Completion {
        key: key(chain, PROCESS),
        label: label.into(),
    })
}

fn step(host: &Host, steps: &[ChainStep]) -> TraceEvent {
    let mut event = event("openat");
    host.enforcer.on_chain_steps(steps, &mut event);
    event
}

fn armed(host: &Host) -> Option<LsmArm> {
    host.lsm.arm_task.entries().first().map(|(_, arm)| *arm)
}

#[tokio::test]
async fn an_arm_denies_the_last_step_for_the_time_the_chain_has_left() {
    let host = armable(Setup::default()).await;
    assert!(host.enforcer.can_arm());
    assert_eq!(host.lsm.control().enabled, 0);
    let before = now_ns();
    step(&host, &[arm("k", PROCESS, &["execve", "ptrace"], false)]);

    let entry = armed(&host).unwrap();
    assert_eq!(host.lsm.arm_task.entries()[0].0, PID);
    assert_eq!(
        (entry.start_ticks, entry.hooks, entry.flags),
        (START_TICKS, EXEC, 0)
    );
    let left = Duration::from_nanos(entry.expires_ns - before);
    assert!(
        left > Duration::from_secs(55) && left <= Duration::from_secs(61),
        "{left:?}"
    );
    assert_eq!(host.lsm.arm_until.entries()[0].1, entry.expires_ns);
    // The object ignores arms while it is off, and no kill policy asked for it.
    assert_eq!(host.lsm.control().enabled, 1);
    assert_eq!(host.enforcer.status().chain_arms, 1);

    step(&host, &[ChainStep::Disarm(key("k", PROCESS))]);
    assert_eq!(armed(&host), None);
    assert_eq!(host.lsm.control().enabled, 1);

    step(&host, &[arm("k", PROCESS, &["execve"], false)]);
    host.enforcer.clear_arms();
    assert_eq!(armed(&host), None);
    assert_eq!(host.lsm.arm_until.entries()[0].1, 0);
    assert_eq!(host.lsm.control().enabled, 0);
}

#[tokio::test]
async fn arms_of_several_chains_add_up_and_the_widest_destination_wins() {
    let host = armable(Setup::default()).await;
    step(&host, &[arm("a", PROCESS, &["connect"], true)]);
    assert_eq!(armed(&host).unwrap().flags, LSM_ARM_PUBLIC);
    step(&host, &[arm("b", PROCESS, &["execve"], false)]);
    let entry = armed(&host).unwrap();
    assert_eq!((entry.hooks, entry.flags), (EXEC | CONNECT, LSM_ARM_PUBLIC));
    step(&host, &[arm("c", PROCESS, &["connect"], false)]);
    assert_eq!(armed(&host).unwrap().flags, 0);
    step(&host, &[ChainStep::Disarm(key("c", PROCESS))]);
    assert_eq!(armed(&host).unwrap().flags, LSM_ARM_PUBLIC);
    step(&host, &[ChainStep::Disarm(key("a", PROCESS))]);
    let entry = armed(&host).unwrap();
    assert_eq!((entry.hooks, entry.flags), (EXEC, 0));
}

#[tokio::test]
async fn nothing_is_armed_that_would_deny_more_than_the_chain_says() {
    let host = armable(Setup::default()).await;
    let agent = Entity::Process {
        pid: std::process::id(),
        start_ns: START_NS,
    };
    let refused = [
        arm("k", agent, &["execve"], false),
        arm("k", PROCESS, &["ptrace"], false),
        arm("k", PROCESS, &["execve"], true),
        arm("k", Entity::Cgroup(1), &["execve"], false),
        arm(
            "k",
            Entity::Process {
                pid: PID,
                start_ns: 0,
            },
            &["execve"],
            false,
        ),
    ];
    step(&host, &refused);
    // The window runs from the event.
    let mut old = TraceEvent {
        timestamp: Timestamp::ZERO,
        ..event("openat")
    };
    host.enforcer
        .on_chain_steps(&[arm("k", PROCESS, &["execve"], false)], &mut old);
    assert!(host.lsm.arm_task.entries().is_empty());
    assert!(host.lsm.arm_cgroup.entries().is_empty());
    assert_eq!(host.enforcer.status().chain_arms, 0);

    step(&host, &[arm("k", Entity::Cgroup(42), &["execve"], false)]);
    assert_eq!(host.lsm.arm_cgroup.entries()[0].0, 42);
}

#[tokio::test]
async fn a_full_map_drops_no_arm_and_takes_a_new_one_once_one_ended() {
    let host = armable(Setup {
        task_arms: 2,
        ..Setup::default()
    })
    .await;
    // The cgroups have a map of their own, so they take no room from the processes.
    for id in [42, 43] {
        step(&host, &[arm("k", Entity::Cgroup(id), &["execve"], false)]);
    }
    let process = |pid| Entity::Process {
        pid,
        start_ns: START_NS,
    };
    let soon = Duration::from_millis(500);
    step(
        &host,
        &[
            arm_for(soon, "k", process(PID), &["execve"], false),
            arm("k", process(PID + 1), &["execve"], false),
            arm("k", process(PID + 2), &["execve"], false),
        ],
    );
    let held = || -> Vec<u32> { host.lsm.arm_task.entries().iter().map(|e| e.0).collect() };
    assert_eq!(held(), [PID, PID + 1]);
    assert_eq!(host.enforcer.status().chain_arms, 4);

    thread::sleep(soon);
    step(&host, &[arm("k", process(PID + 2), &["execve"], false)]);
    assert_eq!(held(), [PID + 1, PID + 2]);
}

#[tokio::test]
async fn an_arm_that_ended_stops_denying_while_a_longer_one_of_its_entry_goes_on() {
    let host = armable(Setup::default()).await;
    let container = Entity::Cgroup(42);
    let soon = Duration::from_millis(200);
    step(
        &host,
        &[
            arm("a", container, &["execve"], false),
            arm("b", container, &["connect"], false),
            arm("c", PROCESS, &["connect"], true),
            arm_for(soon, "d", PROCESS, &["connect"], false),
        ],
    );
    // A completed chain denies for a second more.
    let completed = ChainStep::Complete(Completion {
        key: key("a", container),
        label: "drop and run".into(),
    });
    step(&host, &[completed]);
    let cgroup = || host.lsm.arm_cgroup.entries()[0].1;
    assert_eq!(cgroup().hooks, EXEC | CONNECT);
    assert_eq!(armed(&host).unwrap().flags, 0);

    thread::sleep(Duration::from_millis(1100));
    host.enforcer.take_outcomes(&mut Vec::new());
    assert_eq!(cgroup().hooks, CONNECT);
    assert_eq!(armed(&host).unwrap().flags, LSM_ARM_PUBLIC);
}

#[tokio::test]
async fn a_later_process_with_the_id_starts_clean_and_the_earlier_one_cannot_touch_its_arms() {
    let host = armable(Setup::default()).await;
    let later = Entity::Process {
        pid: PID,
        start_ns: START_NS + 1_000_000_000,
    };
    step(&host, &[arm("a", PROCESS, &["execve"], false)]);
    step(&host, &[arm("b", later, &["connect"], false)]);
    let entry = armed(&host).unwrap();
    assert_eq!(
        (entry.start_ticks, entry.hooks),
        (START_TICKS + 100, CONNECT)
    );

    // The other ring thread reads these late.
    step(&host, &[arm("a", PROCESS, &["execve"], false)]);
    step(&host, &[ChainStep::Disarm(key("b", PROCESS))]);
    assert_eq!(armed(&host), Some(entry));
}

#[tokio::test]
async fn a_shorter_arm_of_another_process_leaves_the_deadline_of_the_longer_one() {
    let host = armable(Setup::default()).await;
    step(&host, &[arm("k", PROCESS, &["execve"], false)]);
    let longest = host.lsm.arm_until.entries()[0].1;
    let other = Entity::Process {
        pid: PID + 1,
        start_ns: START_NS,
    };
    let shorter = Duration::from_secs(5);
    step(&host, &[arm_for(shorter, "k", other, &["execve"], false)]);
    assert_eq!(host.lsm.arm_until.entries()[0].1, longest);
}

#[tokio::test]
async fn clearing_goes_on_past_an_arm_that_cannot_be_removed() {
    let host = armable(Setup::default()).await;
    step(
        &host,
        &[
            arm("k", PROCESS, &["execve"], false),
            arm("k", Entity::Cgroup(42), &["execve"], false),
        ],
    );
    host.lsm.arm_task.fail_after(0);
    host.enforcer.clear_arms();
    assert!(host.lsm.arm_cgroup.entries().is_empty());
    assert_eq!(host.lsm.arm_until.entries()[0].1, 0);
}

#[tokio::test]
async fn a_completed_chain_kills_once_and_names_the_first() {
    let host = host().await;
    assert!(!host.enforcer.can_arm());
    let event = step(
        &host,
        &[complete("a", "drop and run"), complete("b", "other")],
    );
    assert_eq!((event.action, event.policy_id), (Action::Kill, 0));
    assert_eq!(event.signal_outcome, Some(SignalOutcome::Accepted));
    assert_eq!(event.severity, Severity::Info, "only the row is critical");
    assert_eq!(host.signals.killed(), [(PID, START_NS)]);
    let row = host.enforcer.recent_log(1).remove(0);
    assert_eq!(row.policy_name, "Correlation: drop and run");
    assert_eq!(
        (row.mode, row.success),
        (EnforcementMode::Correlation, true)
    );
    assert_eq!(row.event.severity, Severity::Critical);
    assert_eq!(host.enforcer.status().chain_kills, 1);
}

#[tokio::test]
async fn a_chain_kills_no_process_a_policy_killed_already() {
    let host = host().await;
    host.replace(vec![policy(1, "kill")]);
    let mut event = event("execve");
    host.enforcer.on_event(&mut event);
    host.enforcer
        .on_chain_steps(&[complete("a", "drop and run")], &mut event);
    assert_eq!(event.policy_id, 1);
    assert_eq!(host.signals.killed().len(), 1);
    assert_eq!(host.enforcer.status().chain_kills, 0);
}

/// The process exits before the kill, so the row says blocked only when the kernel did refuse the step.
async fn blocked(before_completion: impl Fn(&Host), event_before_arm: bool) -> bool {
    let host = armable(Setup {
        outcome: KillOutcome::Exited,
        ..Setup::default()
    })
    .await;
    let early = event("execve");
    step(&host, &[arm("k", PROCESS, &["execve"], false)]);
    before_completion(&host);
    let mut completing = if event_before_arm {
        early
    } else {
        event("execve")
    };
    host.enforcer
        .on_chain_steps(&[complete("k", "drop and run")], &mut completing);
    let row = host.enforcer.recent_log(1).remove(0);
    let blocked = row.event.signal_outcome == Some(SignalOutcome::Blocked);
    assert_eq!(row.success, blocked);
    blocked
}

#[tokio::test]
async fn a_step_counts_as_denied_only_when_the_arm_was_there_for_it() {
    assert!(blocked(|_| {}, false).await);
    assert!(!blocked(|_| {}, true).await, "armed after the call began");
    let dropped_by_the_kernel = |host: &Host| {
        host.lsm.arm_task.clone().remove(&PID).unwrap();
    };
    assert!(!blocked(dropped_by_the_kernel, false).await);
    assert!(!blocked(|host| host.enforcer.clear_arms(), false).await);
}

#[tokio::test]
async fn a_hook_without_a_program_denies_nothing() {
    let host = armable(Setup {
        missing_hooks: &["bprm_check_security"],
        outcome: KillOutcome::Exited,
        ..Setup::default()
    })
    .await;
    step(&host, &[arm("k", PROCESS, &["execve"], false)]);
    let mut completing = event("execve");
    host.enforcer
        .on_chain_steps(&[complete("k", "drop and run")], &mut completing);
    let row = host.enforcer.recent_log(1).remove(0);
    assert_eq!(row.event.signal_outcome, Some(SignalOutcome::Failed));
}

#[tokio::test]
async fn the_arm_of_a_completed_chain_stays_a_moment() {
    let host = armable(Setup::default()).await;
    step(&host, &[arm("k", PROCESS, &["execve"], false)]);
    let before = now_ns();
    step(&host, &[complete("k", "drop and run")]);
    let left = armed(&host).unwrap().expires_ns - before;
    assert!(left > 0 && left <= 1_100_000_000, "{left}");
}

#[tokio::test]
async fn a_kill_of_a_chain_finds_the_object_on() {
    let host = armable(Setup::default()).await;
    step(&host, &[complete("k", "drop and run")]);
    assert_eq!(host.lsm.control().enabled, 1);
    assert!(host.lsm.arm_task.entries().is_empty());
}

#[tokio::test]
async fn an_arm_written_at_the_second_try_can_still_claim_the_denial() {
    let host = armable(Setup {
        outcome: KillOutcome::Exited,
        ..Setup::default()
    })
    .await;
    host.lsm.arm_task.fail_after(0);
    step(&host, &[arm("k", PROCESS, &["execve"], false)]);
    assert_eq!(host.enforcer.status().chain_arms, 0);
    host.lsm.arm_task.heal();
    step(&host, &[arm("k", PROCESS, &["execve"], false)]);
    let mut completing = event("execve");
    host.enforcer
        .on_chain_steps(&[complete("k", "drop and run")], &mut completing);
    let row = host.enforcer.recent_log(1).remove(0);
    assert_eq!(row.event.signal_outcome, Some(SignalOutcome::Blocked));
}

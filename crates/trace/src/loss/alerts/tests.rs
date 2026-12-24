use std::collections::BTreeMap;

use serde::{Deserialize, de::DeserializeOwned};
use serde_json::Value;
use wafio_host_golden::{Case, load};
use wafio_host_model::trace::{EventKind, KeepNames, QueueClass};

use super::*;

fn counts(noise: u64, watched: u64, significant: u64) -> ClassCounts {
    ClassCounts {
        significant,
        watched,
        noise,
    }
}

fn lost(queue: ClassCounts, delivery: ClassCounts) -> Totals {
    Totals {
        kernel: 0,
        queue,
        delivery,
    }
}

fn ring(dropped: u64, priority_full: u64, priority_lost: u64) -> RingLoss {
    RingLoss {
        dropped,
        priority_full,
        priority_lost,
    }
}

#[test]
fn ring_loss_is_graded_by_what_was_lost() {
    let before = ring(10, 4, 1);
    assert_eq!(ring_loss(before, before), None);
    let cases = [
        (
            ring(25, 4, 1),
            Severity::Medium,
            "15 events dropped from the shared ring",
        ),
        (
            ring(10, 4, 3),
            Severity::High,
            "2 kill-candidate events lost with both rings full",
        ),
        (
            ring(10, 9, 1),
            Severity::Low,
            "5 kill-candidate events overflowed the priority ring",
        ),
        // Counters of a new object start again.
        (ring(2, 0, 0), Severity::Medium, "2 events dropped"),
    ];
    for (now, severity, says) in cases {
        let alert = ring_loss(before, now).expect("a loss");
        assert_eq!((alert.name, alert.severity), (EVENTS_LOST, severity));
        assert!(alert.description.contains(says), "{}", alert.description);
    }
    let all = ring_loss(before, ring(11, 5, 2)).expect("a loss");
    assert_eq!(
        all.description,
        "trace event loss since the last check: 1 kill-candidate events lost with both rings full; a userspace kill \
         policy may not have fired; 1 kill-candidate events overflowed the priority ring; 1 events dropped from the \
         shared ring"
    );
}

#[test]
fn loss_in_the_agent_says_what_the_counters_show() {
    let none = ClassCounts::default();
    let kernel = Totals {
        kernel: 9,
        ..Totals::default()
    };
    assert_eq!(agent_loss(&kernel), None);
    let noise = agent_loss(&lost(counts(1200, 0, 0), none)).expect("a loss");
    assert_eq!((noise.name, noise.severity), (EVENTS_LOST, Severity::Low));
    assert_eq!(
        noise.description,
        "trace events lost in the agent since the last check: send queue full (events arrived faster than the agent \
         sends them): 1200 dropped (0 process, security, medium+ or enforced; 0 sensitive-file accesses below medium; \
         1200 other low-severity file/network)"
    );
    let watched = agent_loss(&lost(counts(5, 7, 0), none)).expect("a loss");
    assert_eq!(watched.severity, Severity::Medium);
    let both = agent_loss(&lost(counts(5, 0, 0), counts(0, 0, 2))).expect("a loss");
    assert_eq!(both.severity, Severity::High);
    assert!(both.description.contains("5 dropped"));
    assert!(both.description.contains(
        "2 in batches the control plane never confirmed (2 process, security, medium+ or enforced; 0 sensitive-file"
    ));
    let delivery = agent_loss(&lost(none, counts(0, 0, 2))).expect("a loss");
    assert!(!delivery.description.contains("send queue"));
}

fn shed(entries: &[(u32, u64)]) -> ByKind {
    let mut by_kind = ByKind::default();
    for &(kind, count) in entries {
        by_kind[kind as usize] = count;
    }
    by_kind
}

#[test]
fn shed_events_over_the_share_of_one_user_are_named_and_high() {
    let now = shed(&[(OVER_SHARE, 7), (EventKind::OPENAT, 3)]);
    let alert = shedding(&ByKind::default(), &now, 1).expect("shed");
    assert_eq!(alert.severity, Severity::High);
    assert!(
        alert.description.starts_with(
            "trace ring headroom: 3 low-severity events shed since the last check (openat=3), and 7 events of any \
             severity from users who sent more than their share; "
        ),
        "{}",
        alert.description
    );
}

#[test]
fn shed_events_are_named_by_kind_and_escalate_when_they_go_on() {
    let before = shed(&[(EventKind::OPENAT, 10)]);
    let now = shed(&[(EventKind::OPENAT, 25), (EventKind::CONNECT, 2)]);
    let none = ByKind::default();
    assert_eq!(shedding(&none, &none, 1), None);
    assert_eq!(shedding(&now, &now, 2), None);
    let first = shedding(&before, &now, 1).expect("shed");
    assert_eq!(
        (first.name, first.severity),
        (EVENTS_SHED, Severity::Medium)
    );
    assert!(first.description.starts_with(
        "trace ring headroom: 17 low-severity events shed since the last check (openat=15 connect=2); "
    ));
    assert!(!first.description.contains("consecutive"));
    let still = shedding(&before, &now, HIGH_STREAK - 1).expect("shed");
    assert_eq!(still.severity, Severity::Medium);
    let sustained = shedding(&before, &now, HIGH_STREAK).expect("shed");
    assert_eq!(sustained.severity, Severity::High);
    assert!(
        sustained
            .description
            .contains("shedding for 6 consecutive checks")
    );
    let large = shedding(&none, &shed(&[(EventKind::OPENAT, HIGH_SHED)]), 1).expect("shed");
    assert_eq!(large.severity, Severity::High);
    let reset = shedding(
        &shed(&[(EventKind::OPENAT, 500)]),
        &shed(&[(EventKind::OPENAT, 3)]),
        1,
    );
    assert!(
        reset
            .expect("shed")
            .description
            .contains("3 low-severity events shed")
    );
}

#[test]
fn a_check_compares_with_the_one_before_and_counts_the_streak() {
    let mut watch = Watch::from(
        ring(5, 0, 0),
        Totals::default(),
        shed(&[(EventKind::OPENAT, 1)]),
    );
    let quiet = watch.check(
        ring(5, 0, 0),
        Totals::default(),
        &shed(&[(EventKind::OPENAT, 1)]),
    );
    assert!(quiet.is_empty());
    for (check, count) in (2..=7).enumerate() {
        let alerts = watch.check(
            ring(5, 0, 0),
            Totals::default(),
            &shed(&[(EventKind::OPENAT, count)]),
        );
        let want = if check + 1 >= 6 {
            Severity::High
        } else {
            Severity::Medium
        };
        assert_eq!(
            alerts
                .iter()
                .map(|alert| alert.severity)
                .collect::<Vec<_>>(),
            [want]
        );
    }
    let all = watch.check(
        ring(6, 0, 0),
        lost(counts(1, 0, 0), ClassCounts::default()),
        &shed(&[(EventKind::OPENAT, 7)]),
    );
    let tags: Vec<_> = all.iter().map(|alert| alert.tag).collect();
    assert_eq!(tags, ["loss", "agentloss"]);
    // The quiet check ended the streak.
    let again = watch.check(
        ring(6, 0, 0),
        lost(counts(1, 0, 0), ClassCounts::default()),
        &shed(&[(EventKind::OPENAT, 8)]),
    );
    assert!(!again[0].description.contains("consecutive"));
}

#[test]
fn the_event_of_an_alert_is_significant_and_dated_to_the_second() {
    let alert = ring_loss(ring(0, 0, 0), ring(1, 0, 0)).expect("a loss");
    let event = alert.event("boot", 42, Timestamp::from_unix_nanos(1_000_000_000_123));
    assert_eq!(&*event.id, "boot-loss-1000000000123");
    assert_eq!(event.timestamp.unix_nanos(), 1_000_000_000_000);
    assert_eq!((event.pid, event.category), (42, Category::SECURITY));
    assert_eq!(
        KeepNames::builtin().class_of(&event),
        QueueClass::Significant
    );
}

fn golden<I: DeserializeOwned>(name: &str) -> Vec<Case<I>> {
    load(&format!("loss_alerts_{name}"))
}

fn check_alert<I>(case: &Case<I>, alert: Option<Alert>) {
    let at = Timestamp::from_unix_nanos(1_735_787_045_000_000_000);
    let Some(alert) = alert else {
        case.check(&Value::Null);
        return;
    };
    let mut event = serde_json::to_value(alert.event("boot", 0, at)).expect("an event");
    let fields = event.as_object_mut().expect("an object");
    fields.remove("event_id");
    case.check(&event);
}

#[test]
fn alerts_match_the_golden_events() {
    #[derive(Deserialize)]
    struct Agent {
        kernel: u64,
        /// Significant, watched, noise.
        queue: [u64; 3],
        delivery: [u64; 3],
    }
    let classes = |[significant, watched, noise]: [u64; 3]| counts(noise, watched, significant);
    for case in golden::<Agent>("agent") {
        let totals = Totals {
            kernel: case.input.kernel,
            queue: classes(case.input.queue),
            delivery: classes(case.input.delivery),
        };
        check_alert(&case, agent_loss(&totals));
    }

    #[derive(Deserialize)]
    struct Counted {
        bulk_lost: u64,
        priority_full: u64,
        priority_lost: u64,
    }
    #[derive(Deserialize)]
    struct Kernel {
        previous: Counted,
        current: Counted,
    }
    let rings = |c: &Counted| ring(c.bulk_lost, c.priority_full, c.priority_lost);
    for case in golden::<Kernel>("kernel") {
        let alert = ring_loss(rings(&case.input.previous), rings(&case.input.current));
        check_alert(&case, alert);
    }

    #[derive(Deserialize)]
    struct Shed {
        previous: Option<BTreeMap<u32, u64>>,
        current: BTreeMap<u32, u64>,
        streak: u32,
    }
    let by_kind = |map: &BTreeMap<u32, u64>| {
        shed(
            &map.iter()
                .map(|(&kind, &count)| (kind, count))
                .collect::<Vec<_>>(),
        )
    };
    for case in golden::<Shed>("shed") {
        let previous = by_kind(case.input.previous.as_ref().unwrap_or(&BTreeMap::new()));
        let alert = shedding(&previous, &by_kind(&case.input.current), case.input.streak);
        check_alert(&case, alert);
    }
}

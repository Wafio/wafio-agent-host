use wafio_host_model::trace::{Category, EventKind, KeepNames};

use super::*;

fn event(tid: u32, category: Category, severity: Severity) -> TraceEvent {
    TraceEvent {
        tid,
        category,
        severity,
        ..TraceEvent::default()
    }
}

fn noise(tid: u32) -> TraceEvent {
    event(tid, Category::FILE, Severity::Info)
}

/// Significant and not urgent.
fn kept(tid: u32) -> TraceEvent {
    event(tid, Category::PROCESS, Severity::Info)
}

fn open(tid: u32, path: &str) -> TraceEvent {
    TraceEvent {
        kind: EventKind::OPENAT,
        filename: path.into(),
        ..noise(tid)
    }
}

fn push(queue: &mut SendQueue, event: TraceEvent) {
    let class = KeepNames::builtin().class_of(&event);
    queue.push(Queued {
        item: QueuedEvent {
            event: Arc::new(event),
            class,
            container: None,
        },
        decided: None,
    });
}

fn pop(queue: &mut SendQueue, limit: usize) -> Vec<u32> {
    let mut out = Vec::new();
    queue.pop(limit, &mut out);
    out.iter().map(|queued| queued.item.event.tid).collect()
}

fn lost(queue: &SendQueue) -> (u64, u64, u64) {
    let lost = queue.lost();
    (lost.significant, lost.watched, lost.noise)
}

#[test]
fn a_full_queue_drops_noise_first() {
    let mut queue = SendQueue::bounded(4, MAX_BYTES);
    for event in [noise(1), kept(2), noise(3), kept(4)] {
        push(&mut queue, event);
    }
    // Each evicts the oldest noise event left: 1, then 3, then 6.
    for event in [kept(5), noise(6), kept(7)] {
        push(&mut queue, event);
    }
    push(&mut queue, noise(8));
    assert_eq!(lost(&queue), (0, 0, 4));
    push(&mut queue, kept(9));
    assert_eq!(lost(&queue), (1, 0, 4));
    assert_eq!(pop(&mut queue, usize::MAX), [4, 5, 7, 9]);
    assert_eq!(queue.len(), 0);
}

#[test]
fn events_leave_in_the_order_they_came() {
    let mut queue = SendQueue::new();
    for tid in 1..=10 {
        let next = if tid % 3 == 0 { kept(tid) } else { noise(tid) };
        push(&mut queue, next);
    }
    assert_eq!(pop(&mut queue, 4), [1, 2, 3, 4]);
    push(&mut queue, kept(11));
    assert_eq!(pop(&mut queue, usize::MAX), [5, 6, 7, 8, 9, 10, 11]);
}

#[test]
fn a_flood_of_watched_reads_keeps_what_matters_more() {
    let mut queue = SendQueue::bounded(4, MAX_BYTES);
    push(&mut queue, kept(1));
    push(&mut queue, noise(2));
    push(&mut queue, event(3, Category::SECURITY, Severity::High));
    for tid in 10..1010 {
        push(&mut queue, open(tid, "/etc/pam.d/common-auth"));
    }
    assert_eq!(lost(&queue), (0, 998, 1));
    assert_eq!(pop(&mut queue, usize::MAX), [1, 3, 1008, 1009]);

    let mut full = SendQueue::bounded(2, MAX_BYTES);
    push(&mut full, kept(1));
    push(&mut full, kept(2));
    push(&mut full, open(3, "/etc/pam.d/common-auth"));
    assert_eq!(
        (pop(&mut full, usize::MAX), lost(&full)),
        (vec![1, 2], (0, 1, 0))
    );
}

#[test]
fn a_flood_of_cheap_reads_keeps_a_watched_one_with_its_class() {
    let mut queue = SendQueue::bounded(4, MAX_BYTES);
    push(&mut queue, open(1, "/etc/pam.d/common-auth"));
    for tid in 2..100 {
        push(&mut queue, open(tid, "/etc/hostname"));
    }
    let mut out = Vec::new();
    queue.pop(usize::MAX, &mut out);
    let got: Vec<_> = out
        .iter()
        .map(|queued| (queued.item.event.tid, queued.item.class))
        .collect();
    assert_eq!(got.first(), Some(&(1, QueueClass::Watched)));
    assert_eq!(got.get(1).map(|got| got.1), Some(QueueClass::Noise));
    assert_eq!(lost(&queue), (0, 0, 95));
}

#[test]
fn urgent_events_are_counted_and_dropped_last() {
    let mut queue = SendQueue::bounded(3, MAX_BYTES);
    push(&mut queue, kept(1));
    push(&mut queue, noise(2));
    push(&mut queue, event(3, Category::FILE, Severity::Medium));
    assert!(!queue.urgent());
    pop(&mut queue, usize::MAX);
    let mut killed = noise(4);
    killed.action = Action::Kill;
    let mut outcome = kept(5);
    outcome.outcome_update = true;
    push(&mut queue, event(3, Category::PROCESS, Severity::High));
    push(&mut queue, killed);
    push(&mut queue, outcome);
    assert!(queue.urgent());
    // Full of urgent events: an ordinary one is dropped itself, whatever its class.
    push(&mut queue, kept(6));
    assert_eq!(lost(&queue), (1, 0, 0));
    push(&mut queue, event(7, Category::SECURITY, Severity::Critical));
    assert_eq!(pop(&mut queue, 2), [4, 5]);
    assert!(queue.urgent());
    assert_eq!(pop(&mut queue, usize::MAX), [7]);
    assert!(!queue.urgent());
}

#[test]
fn a_flood_of_high_events_does_not_push_out_a_kill() {
    let mut queue = SendQueue::bounded(3, MAX_BYTES);
    let mut killed = kept(1);
    killed.action = Action::Kill;
    push(&mut queue, killed);
    let mut outcome = kept(2);
    outcome.outcome_update = true;
    push(&mut queue, outcome);
    for tid in 3..10 {
        push(&mut queue, event(tid, Category::PROCESS, Severity::High));
    }
    assert!(queue.urgent());
    assert_eq!(pop(&mut queue, usize::MAX), [1, 2, 9]);
    assert_eq!(lost(&queue), (6, 0, 0));
}

#[test]
fn long_strings_count_against_the_bytes_of_the_queue() {
    let long = |tid| {
        let mut event = kept(tid);
        event.args = "x".repeat(100).into();
        event
    };
    let mut queue = SendQueue::bounded(100, 250);
    push(&mut queue, noise(1));
    for tid in 2..=4 {
        push(&mut queue, long(tid));
    }
    assert_eq!(pop(&mut queue, usize::MAX), [3, 4]);
    assert_eq!(lost(&queue), (1, 0, 1));
    push(
        &mut queue,
        TraceEvent {
            args: "x".repeat(300).into(),
            ..kept(5)
        },
    );
    assert_eq!((queue.len(), lost(&queue)), (0, (2, 0, 1)));
}

#[test]
fn a_burst_gives_its_memory_back_once_drained() {
    let mut queue = SendQueue::new();
    for tid in 0..5000 {
        push(&mut queue, noise(tid));
    }
    pop(&mut queue, 4999);
    assert!(queue.queues[NOISE].capacity() >= 5000);
    pop(&mut queue, 1);
    assert!(queue.queues[NOISE].capacity() <= KEPT_CAPACITY);
    push(&mut queue, noise(7));
    assert_eq!(pop(&mut queue, usize::MAX), [7]);
}

#[test]
fn a_queue_that_drains_slower_than_it_fills_drops_nothing_until_full() {
    let mut queue = SendQueue::bounded(1000, MAX_BYTES);
    let (mut next, mut want) = (0, 0);
    for _ in 0..5 {
        for _ in 0..700 {
            push(&mut queue, noise(next));
            next += 1;
        }
        for tid in pop(&mut queue, 650) {
            assert_eq!(tid, want);
            want += 1;
        }
    }
    assert_eq!((queue.len(), lost(&queue)), (250, (0, 0, 0)));
    while queue.len() <= 1000 && lost(&queue).2 == 0 {
        push(&mut queue, noise(next));
        next += 1;
    }
    assert_eq!((queue.len(), lost(&queue)), (1000, (0, 0, 1)));
    assert_eq!(pop(&mut queue, 1), [want + 1]);
}

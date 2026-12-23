use super::*;

fn counts(noise: u64, watched: u64, significant: u64) -> ClassCounts {
    ClassCounts {
        significant,
        watched,
        noise,
    }
}

fn totals(kernel: u64, queue: ClassCounts, delivery: ClassCounts) -> Totals {
    Totals {
        kernel,
        queue,
        delivery,
    }
}

/// `minutes` after half past a minute.
fn at(minutes: i64) -> Timestamp {
    Timestamp::from_unix_nanos((29_000_000 * 60 + 30 + minutes * 60) * 1_000_000_000)
}

#[test]
fn the_status_covers_the_last_hour_and_remembers_the_last_loss() {
    let mut history = History::new();
    history.observe(at(0), Totals::default());
    assert_eq!(history.recent(at(0)), (ClassCounts::default(), None));
    let burst = totals(2, counts(100, 4, 3), ClassCounts::default());
    history.observe(at(5), burst);
    let later = totals(2, counts(100, 4, 3), counts(10, 0, 1));
    history.observe(at(30), later);
    assert_eq!(history.recent(at(30)), (counts(110, 4, 6), Some(at(30))));
    history.observe(at(31), later);
    assert_eq!(history.recent(at(65)), (counts(10, 0, 1), Some(at(30))));
    assert_eq!(
        history.recent(at(91)),
        (ClassCounts::default(), Some(at(30)))
    );
    // The bucket of an hour before is used again, not added to.
    history.observe(at(65), totals(2, counts(105, 4, 3), counts(10, 0, 1)));
    assert_eq!(history.recent(at(65)).0, counts(15, 0, 1));
}

#[test]
fn a_counter_that_started_again_counts_in_full() {
    let mut history = History::new();
    let kernel = |kernel| Totals {
        kernel,
        ..Totals::default()
    };
    history.observe(at(0), kernel(500));
    history.observe(at(0), kernel(7));
    assert_eq!(history.recent(at(0)).0.significant, 507);
}

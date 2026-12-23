use super::*;

fn event(tid: u32, category: Category, severity: Severity) -> Arc<TraceEvent> {
    Arc::new(TraceEvent {
        tid,
        category,
        severity,
        ..TraceEvent::default()
    })
}

fn tids(recent: &Recent, query: RecentQuery) -> Vec<u32> {
    let page = recent.page(&query);
    page.records.iter().map(|event| event.tid).collect()
}

#[test]
fn a_category_keeps_its_own_events_and_the_filters_apply_oldest_first() {
    let mut recent = Recent::new();
    recent.push(&event(1, Category::PROCESS, Severity::High));
    recent.push(&event(2, Category::FILE, Severity::Info));
    recent.push(&event(
        3,
        Category::PROCESS.union(Category::FILE),
        Severity::Info,
    ));
    recent.push(&event(4, Category::FILE, Severity::High));
    let file = Some(Category::FILE);
    let query = RecentQuery {
        category: file,
        ..RecentQuery::default()
    };
    // The first category of an event takes it.
    assert_eq!(tids(&recent, query), [2, 4]);
    let all = RecentQuery::default();
    assert_eq!(tids(&recent, all), [1, 2, 3, 4]);
    let high = RecentQuery {
        min_severity: Severity::High,
        ..all
    };
    assert_eq!(tids(&recent, high), [1, 4]);
    assert_eq!(tids(&recent, RecentQuery { limit: 2, ..all }), [3, 4]);
    let other = RecentQuery {
        category: Some(Category::CONTAINER),
        ..all
    };
    assert_eq!(tids(&recent, other), [1, 2, 3, 4]);
}

#[test]
fn a_position_reads_on_and_counts_what_was_overwritten() {
    let mut recent = Recent::new();
    for tid in 1..=ALL as u32 + 3 {
        recent.push(&event(tid, Category::NETWORK, Severity::Info));
    }
    let page = recent.page(&RecentQuery {
        after: Some(0),
        limit: 2,
        ..RecentQuery::default()
    });
    assert_eq!((page.skipped, page.last), (3, 5));
    assert_eq!(page.records.first().map(|event| event.tid), Some(4));
    let network = recent.page(&RecentQuery {
        category: Some(Category::NETWORK),
        ..RecentQuery::default()
    });
    assert_eq!(network.records.len(), PER_CATEGORY);
}

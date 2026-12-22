use super::*;

fn ring(capacity: usize, records: u32) -> RecentRing<u32> {
    let mut ring = RecentRing::new(capacity);
    for record in 1..=records {
        ring.push(record);
    }
    ring
}

fn page(ring: &RecentRing<u32>, after: Option<u64>, limit: usize) -> (Vec<u32>, u64, u64) {
    let page = ring.page(after, limit, |_| true);
    (page.records, page.last, page.skipped)
}

#[test]
fn without_a_position_the_newest_records_come_oldest_first() {
    assert_eq!(page(&ring(3, 0), None, 10), (vec![], 0, 0));
    assert_eq!(page(&ring(3, 5), None, 10), (vec![3, 4, 5], 5, 0));
    assert_eq!(page(&ring(3, 5), None, 2), (vec![4, 5], 5, 0));
    // A ring of no size still holds the last record.
    assert_eq!(page(&ring(0, 2), None, 10), (vec![2], 2, 0));
}

#[test]
fn a_position_reads_each_record_once() {
    assert_eq!(page(&ring(4, 0), Some(0), 10), (vec![], 0, 0));
    let held = ring(4, 3);
    assert_eq!(page(&held, Some(0), 2), (vec![1, 2], 2, 0));
    assert_eq!(page(&held, Some(2), 2), (vec![3], 3, 0));
    assert_eq!(page(&held, Some(3), 2), (vec![], 3, 0));
}

#[test]
fn a_reader_that_fell_behind_is_told_how_much_it_missed() {
    let held = ring(4, 7);
    assert_eq!(page(&held, Some(3), 10), (vec![4, 5, 6, 7], 7, 0));
    assert_eq!(page(&held, Some(1), 3), (vec![4, 5, 6], 6, 2));
    assert_eq!(page(&held, Some(0), 10), (vec![4, 5, 6, 7], 7, 3));
}

#[test]
fn a_position_past_the_newest_record_reads_on_from_it() {
    assert_eq!(page(&ring(4, 2), Some(900), 10), (vec![], 2, 0));
    assert_eq!(page(&ring(4, 2), Some(u64::MAX), 10), (vec![], 2, 0));
}

#[test]
fn records_the_filter_refuses_count_as_read_but_not_against_the_limit() {
    let held = ring(8, 8);
    let even = |record: &u32| record.is_multiple_of(2);
    let first = held.page(Some(0), 2, even);
    assert_eq!((first.records, first.last), (vec![2, 4], 5));
    let rest = held.page(Some(first.last), 2, even);
    assert_eq!((rest.records, rest.last), (vec![6, 8], 8));
    assert_eq!(held.page(None, 3, even).records, [4, 6, 8]);
}

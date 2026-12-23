use std::time::{Duration, Instant};

use super::{MAX_REFUSALS, REFUSAL_REPEAT, Refusals};

#[test]
fn a_repeated_refusal_is_logged_once_a_minute() {
    let mut refusals = Refusals::default();
    let start = Instant::now();
    assert_eq!(refusals.note((3, 40), start), Some(0));
    for _ in 0..1000 {
        assert_eq!(refusals.note((3, 40), start + Duration::from_secs(1)), None);
    }
    // Another process or policy has its own line.
    assert_eq!(refusals.note((3, 41), start), Some(0));
    assert_eq!(refusals.note((4, 40), start), Some(0));
    assert_eq!(refusals.note((3, 40), start + REFUSAL_REPEAT), Some(1000));
}

#[test]
fn the_refusals_kept_stay_bounded() {
    let mut refusals = Refusals::default();
    let now = Instant::now();
    for pid in 0..3 * MAX_REFUSALS as u32 {
        assert_eq!(refusals.note((1, pid), now), Some(0));
    }
    assert!(refusals.0.len() <= MAX_REFUSALS);
}

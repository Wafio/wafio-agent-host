use super::*;

fn now() -> Timestamp {
    "2026-01-02T03:04:05Z".parse().unwrap()
}

fn after(seconds: u64) -> Timestamp {
    now().checked_add(Duration::from_secs(seconds)).unwrap()
}

fn sizing(scale: f64, source: &'static str, maps: &[(&'static str, Option<u64>)]) -> MapSizing {
    let maps = maps
        .iter()
        .map(|&(name, seconds_ago)| MapCapacity {
            name,
            last_full_at: seconds_ago.map(|ago| {
                Timestamp::from_unix_nanos(now().unix_nanos() - ago as i64 * 1_000_000_000)
            }),
            ..MapCapacity::default()
        })
        .collect();
    MapSizing {
        scale,
        source,
        maps,
        ..MapSizing::default()
    }
}

#[test]
fn the_warning_names_the_maps_full_in_the_last_ten_minutes() {
    let sizes = sizing(
        0.24,
        "auto",
        &[
            ("wafio_conntrack", Some(30)),
            ("wafio_syn_state", None),
            ("wafio_rate_state", Some(599)),
            ("wafio_portscan", Some(600)),
            ("wafio_jail", Some(3600)),
        ],
    );
    assert_eq!(
        sizes.full_warning(now()).as_deref(),
        Some(
            "eBPF maps full in the last 10 minutes: wafio_conntrack, wafio_rate_state. Map scale 0.24 (auto): \
             raise WAFIO_EBPF_MAP_SCALE (at most 1) or look for a flood."
        )
    );
    assert_eq!(sizes.full_warning(after(660)), None);
    assert_eq!(
        sizing(1.0, "auto", &[("wafio_jail", None)]).full_warning(now()),
        None
    );
}

#[test]
fn the_scale_is_written_with_three_digits() {
    for (scale, written) in [(0.001, "0.001 "), (1.0, "1 "), (0.123456, "0.123 ")] {
        let warning = sizing(scale, "forced", &[("wafio_jail", Some(1))])
            .full_warning(now())
            .unwrap();
        assert!(
            warning.contains(&format!("Map scale {written}(forced)")),
            "{warning}"
        );
    }
}

#[test]
fn a_map_that_stays_full_warns_once_in_ten_minutes() {
    let mut tracker = FullTracker::default();
    let mut note = |map, seconds, full| {
        let note = tracker.note(map, after(seconds), full);
        (note.last_full, note.warn)
    };
    assert_eq!(note("m", 0, false), (None, false));
    assert_eq!(note("m", 30, true), (Some(after(30)), true));
    assert_eq!(note("m", 60, true), (Some(after(60)), false));
    assert_eq!(note("m", 90, false), (Some(after(60)), false));
    assert_eq!(note("m", 630, true), (Some(after(630)), true));
    assert_eq!(note("other", 60, true), (Some(after(60)), true));
}

#[test]
fn a_map_that_counts_refused_inserts_was_full_when_the_count_grew() {
    let mut tracker = FullTracker::default();
    let mut note = |seconds, refused| {
        let note = tracker.note_refused("m", after(seconds), refused);
        (note.last_full, note.warn)
    };
    assert_eq!(note(0, 0), (None, false));
    assert_eq!(note(30, 5), (Some(after(30)), true));
    assert_eq!(note(60, 5), (Some(after(30)), false));
    assert_eq!(note(120, 9), (Some(after(120)), false));
}

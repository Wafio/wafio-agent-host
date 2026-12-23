use wafio_host_bpf::{HostMemory, PerCpu, SizedMap, fake::FakeMap, fake::trace_maps};

use super::*;

fn sizes(maps: Vec<SizedMap>) -> MapSizes {
    MapSizes {
        scale: 0.5,
        source: ScaleSource::Forced,
        memory: HostMemory {
            bytes: 1 << 30,
            source: MemorySource::Cgroup,
        },
        possible_cpus: 4,
        maps,
        warning: None,
    }
}

fn sized() -> MapSizes {
    let map = |name, max_entries, default_max_entries| SizedMap {
        name,
        max_entries,
        default_max_entries,
    };
    sizes(vec![
        map(PENDING, 1024, 2048),
        map(EVENTS, 8 << 20, 16 << 20),
    ])
}

fn at(seconds: i64) -> Timestamp {
    Timestamp::from_unix_nanos(seconds * 1_000_000_000)
}

#[test]
fn a_map_that_refused_since_the_last_sample_was_full() {
    let mut maps = trace_maps().runtime;
    let dropped = FakeMap::<u32, PerCpu<u64>>::array(32);
    maps.dropped = dropped.clone().boxed();
    let mut pending = FakeMap::<u64, ()>::new(2048).boxed();
    pending.insert(&7, &()).expect("room");
    maps.open_pending = Some(pending);
    let mut usage = Usage::default();

    let unsampled = usage.sizing(&maps, &sized()).expect("sized");
    assert_eq!(
        (unsampled.source, unsampled.memory_source),
        ("forced", "cgroup")
    );
    assert_eq!(unsampled.sampled_at, None);
    let names: Vec<_> = unsampled.maps.iter().map(|map| map.name).collect();
    assert_eq!(names, [PENDING, EVENTS]);
    assert_eq!(unsampled.maps[0].entries, None);

    usage.sample(&maps, &sized(), at(10));
    let first = usage.sizing(&maps, &sized()).expect("sized");
    assert_eq!(first.maps[0].entries, Some(1));
    assert_eq!(
        (first.maps[1].max_entries, first.maps[1].full_count),
        (8 << 20, Some(0))
    );
    assert_eq!(first.maps[1].last_full_at, None);

    dropped
        .clone()
        .boxed()
        .insert(&0, &PerCpu(vec![2, 3]))
        .expect("a slot");
    usage.sample(&maps, &sized(), at(40));
    let full = usage.sizing(&maps, &sized()).expect("sized");
    assert_eq!(
        (full.maps[1].full_count, full.maps[1].last_full_at),
        (Some(5), Some(at(40)))
    );
}

#[test]
fn maps_that_were_not_sized_are_not_reported() {
    let maps = trace_maps().runtime;
    let mut usage = Usage::default();
    usage.sample(&maps, &sizes(Vec::new()), at(1));
    assert_eq!(usage.sizing(&maps, &sizes(Vec::new())), None);
    assert_eq!(ring_bytes(&sizes(Vec::new())), 16 << 20);
}

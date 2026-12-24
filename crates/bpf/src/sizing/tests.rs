use std::{collections::BTreeMap, fs, path::Path};

use serde::Deserialize;
use serde_json::{Value, json};
use tempfile::TempDir;
use wafio_host_golden::{Case, load};

use super::*;

const GIB: u64 = 1 << 30;

/// The files `HostMemory::read` looks at, under a temporary root. An empty text is a missing file.
fn root(meminfo: &str, self_cgroup: &str, memory_max: &[(&str, &str)]) -> TempDir {
    let root = tempfile::tempdir().unwrap();
    let write = |path: &Path, text: &str| {
        let path = root.path().join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    };
    if !meminfo.is_empty() {
        write("proc/meminfo".as_ref(), meminfo);
    }
    if !self_cgroup.is_empty() {
        write("proc/self/cgroup".as_ref(), self_cgroup);
    }
    for (cgroup, limit) in memory_max {
        let dir = Path::new("sys/fs/cgroup").join(cgroup);
        write(&dir.join("memory.max"), limit);
    }
    root
}

fn memory(bytes: u64) -> HostMemory {
    HostMemory {
        bytes,
        source: MemorySource::Meminfo,
    }
}

fn sizes(share: f64, cpus: u32) -> MapSizes {
    MapSizes::resolve(MapScale::Share(share), memory(16 * GIB), cpus).unwrap()
}

fn size(sizes: &MapSizes, map: &str) -> u32 {
    sizes.max_entries(map).unwrap()
}

#[derive(Deserialize)]
struct Input {
    setting: String,
    cpus: u32,
    meminfo: String,
    self_cgroup: String,
    memory_max: Option<BTreeMap<String, String>>,
}

fn resolved(input: &Input) -> Result<Value, SizingError> {
    let limits: Vec<(&str, &str)> = input
        .memory_max
        .iter()
        .flatten()
        .map(|(cgroup, limit)| (cgroup.as_str(), limit.as_str()))
        .collect();
    let root = root(&input.meminfo, &input.self_cgroup, &limits);
    let scale = input.setting.parse()?;
    let sizes = MapSizes::resolve(scale, HostMemory::read(root.path()), input.cpus)?;
    let entries: BTreeMap<&str, u32> = sizes
        .maps
        .iter()
        .map(|map| (map.name, map.max_entries))
        .collect();
    Ok(json!({
        "scale": sizes.scale,
        "source": sizes.source.to_string(),
        "memory_bytes": sizes.memory.bytes,
        "memory_source": sizes.memory.source.to_string(),
        "cpus": sizes.possible_cpus,
        "entries": entries,
        "estimated_bytes": sizes.estimated_bytes(),
        "warning": sizes.warning.as_deref().unwrap_or_default(),
        "log_line": sizes.log_line(),
    }))
}

#[test]
fn golden_map_sizes() {
    for case in load::<Vec<Case<Input>>>("map_sizes") {
        let actual =
            resolved(&case.input).unwrap_or_else(|error| json!({ "error": error.to_string() }));
        case.check(&actual);
    }
}

#[test]
fn reads_a_scale() {
    for (setting, share) in [
        ("1", 1.0),
        ("1.0", 1.0),
        ("0.5", 0.5),
        ("0.001", 0.001),
        (".25", 0.25),
        (" 1. ", 1.0),
    ] {
        assert_eq!(setting.parse::<MapScale>().unwrap(), MapScale::Share(share));
    }
    for setting in ["auto", "AUTO", "", "  "] {
        assert_eq!(setting.parse::<MapScale>().unwrap(), MapScale::Auto);
    }
    for setting in [
        "0", "0.0", "-1", "+1", "1.5", "2", "abc", "NaN", "Inf", "+Inf", "1e-3", "0x1", "1,5",
        "0.5.1", ".",
    ] {
        assert!(setting.parse::<MapScale>().is_err(), "{setting:?}");
    }
}

#[test]
fn a_share_out_of_range_is_refused() {
    for share in [0.0, -1.0, 1.5, f64::NAN, f64::INFINITY] {
        let sizes = MapSizes::resolve(MapScale::Share(share), memory(GIB), 1);
        assert!(sizes.is_err(), "{share}");
    }
}

#[test]
fn a_bigger_host_never_gets_a_smaller_map() {
    for cpus in [1, 64] {
        let mut before = BTreeMap::new();
        for gib in [1, 2, 4, 8, 16] {
            let sizes = MapSizes::resolve(MapScale::Auto, memory(gib * GIB), cpus).unwrap();
            for row in &TABLE {
                let size = size(&sizes, row.name);
                let floor = row.floor.max((row.per_cpu * cpus).min(row.ceiling));
                assert!((floor..=row.ceiling).contains(&size), "{} {size}", row.name);
                assert!(gib < 8 || size == row.ceiling, "{} {size}", row.name);
                assert!(size >= before.insert(row.name, size).unwrap_or(0));
            }
            let ring = size(&sizes, RING);
            assert!(ring.is_power_of_two() && (RING_MIN..=RING_MAX).contains(&ring));
        }
    }
}

#[test]
fn an_lru_floor_follows_the_cpus_up_to_the_ceiling() {
    let many = sizes(0.001, 64);
    for map in ["wafio_bandwidth", "wafio_geoip", "wafio_conntrack"] {
        assert_eq!(size(&many, map), 65_536, "{map}");
    }
    // The second flow table takes a quarter of the entries a CPU.
    assert_eq!(size(&many, "wafio_conntrack_in"), 16_384);
    assert_eq!(size(&sizes(0.001, 128), "wafio_conntrack_in"), 32_768);
    // A hash map is not raised by the CPU count.
    assert_eq!(size(&many, "wafio_syn_state"), 16_384);
    assert_eq!(size(&sizes(0.001, 1), "wafio_bandwidth"), 8_192);
    assert_eq!(size(&sizes(0.001, 4096), "wafio_bandwidth"), 100_000);
}

#[test]
fn sizes_are_proportional_and_truncate() {
    let half = sizes(0.5, 1);
    assert_eq!(size(&half, "wafio_conntrack"), 250_000);
    assert_eq!(size(&half, "wafio_syn_state"), 100_000);
    assert_eq!(size(&half, RING), 8 << 20);
    let small = MapSizes::resolve(MapScale::Auto, memory(1962 << 20), 1).unwrap();
    assert_eq!(size(&small, "wafio_conntrack"), 119_750);
    assert_eq!(size(&small, "wafio_syn_state"), 47_900);
    assert_eq!(size(&small, RING), 4 << 20);
    assert!((38 << 20..=48 << 20).contains(&small.estimated_bytes()));
    assert!(!small.log_line().contains('\n'));
}

#[test]
fn memory_is_the_smaller_of_the_host_and_its_cgroup_limits() {
    const MEMINFO: &str = "MemTotal:        2009700 kB\nMemFree:          100000 kB\n";
    const OWN: &str = "0::/system.slice/agent.service\n";
    const UNIT: &str = "system.slice/agent.service";
    const TOTAL: u64 = 2_009_700 * 1024;
    let read = |meminfo: &str, own: &str, limits: &[(&str, &str)]| {
        let memory = HostMemory::read(root(meminfo, own, limits).path());
        (memory.bytes, memory.source)
    };
    let parent = [(UNIT, "max\n"), ("system.slice", "268435456\n")];
    assert_eq!(
        read(MEMINFO, OWN, &parent),
        (268_435_456, MemorySource::Cgroup)
    );
    assert_eq!(read(MEMINFO, OWN, &[]), (TOTAL, MemorySource::Meminfo));
    assert_eq!(read(MEMINFO, "", &[]), (TOTAL, MemorySource::Meminfo));
    for meminfo in ["MemTotal: 0 kB\n", "MemTotal: 1 kB extra\n", ""] {
        assert_eq!(read(meminfo, OWN, &[]), (0, MemorySource::Unknown));
    }
    // A path that climbs out of the cgroup root reads nothing outside it: this file is `sys/fs/memory.max`.
    let outside = [("..", "1024\n")];
    assert_eq!(
        read(MEMINFO, "0::/..\n", &outside),
        (TOTAL, MemorySource::Meminfo)
    );
}

#[test]
fn every_sized_map_is_in_the_table_once() {
    let mut names: Vec<&str> = TABLE.iter().map(|row| row.name).collect();
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), TABLE.len());
    for row in &TABLE {
        assert!(row.floor > 0 && row.floor <= row.ceiling && row.entry_bytes > 0);
    }
    assert_eq!(sizes(1.0, 1).maps.len(), TABLE.len() + 1);
}

#[test]
fn every_online_cpu_is_a_possible_one() {
    let online = aya::util::online_cpus().unwrap().len();
    assert!(possible_cpus().unwrap() as usize >= online);
}

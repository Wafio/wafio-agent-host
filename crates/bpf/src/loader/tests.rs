//! Tests of the loader: those on the built objects run when they are there, those in the kernel only as root.

mod kernel;

use std::{collections::BTreeMap, env, fs, path::PathBuf};

use aya_obj::{Map, Object};

use super::*;
use crate::{HostMemory, MapScale, MapSizes, MemorySource};

/// `WAFIO_TEST_BPF_DIR`, else `build/ebpf` of the repository when it was built.
pub(crate) fn built_objects() -> Option<PathBuf> {
    if let Some(dir) = env::var_os("WAFIO_TEST_BPF_DIR") {
        return Some(dir.into());
    }
    let built = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../build/ebpf");
    let found = built.join("wafio_xdp.o").exists().then_some(built);
    if found.is_none() {
        eprintln!("skipped: no built objects; run scripts/build-ebpf.sh or set WAFIO_TEST_BPF_DIR");
    }
    found
}

fn full_sizes() -> MapSizes {
    let memory = HostMemory {
        bytes: 16 << 30,
        source: MemorySource::Meminfo,
    };
    MapSizes::resolve(MapScale::Auto, memory, 1).unwrap()
}

fn declared_maps(dir: &Path, object: &str) -> BTreeMap<String, Map> {
    let data = fs::read(dir.join(object)).unwrap();
    let maps = Object::parse(&known_sections(data)).unwrap().maps;
    // `.rodata` and the like are no maps of the C source.
    maps.into_iter()
        .filter(|(name, _)| !name.starts_with('.'))
        .collect()
}

fn definition(map: &Map) -> [u32; 5] {
    [
        map.map_type(),
        map.key_size(),
        map.value_size(),
        map.max_entries(),
        map.map_flags(),
    ]
}

#[test]
fn a_sized_map_is_declared_at_its_largest_size() {
    let Some(dir) = built_objects() else { return };
    let sizes = full_sizes();
    let mut found = 0;
    for object in ["wafio_xdp.o", "wafio_tc.o", "wafio_trace.o"] {
        let maps = declared_maps(&dir, object);
        for sized in &sizes.maps {
            let Some(map) = maps.get(sized.name) else {
                continue;
            };
            found += 1;
            assert_eq!(
                map.max_entries(),
                sized.default_max_entries,
                "{}",
                sized.name
            );
            // Hash, LRU hash or ring buffer, preallocated.
            assert!([1, 9, 27].contains(&map.map_type()), "{}", sized.name);
            assert_eq!(map.map_flags() & 1, 0, "{}", sized.name);
        }
    }
    // Every row is in an object; the two flow tables are in two.
    assert_eq!(found, sizes.maps.len() + 2);
}

#[test]
fn the_shared_lists_name_what_two_objects_declare_alike() {
    let Some(dir) = built_objects() else { return };
    for (first, second, shared) in [
        ("wafio_xdp.o", "wafio_tc.o", &firewall::SHARED[..]),
        ("wafio_trace.o", "wafio_lsm.o", &trace::SHARED[..]),
    ] {
        let (first, second) = (declared_maps(&dir, first), declared_maps(&dir, second));
        let both: Vec<&str> = first
            .keys()
            .filter(|name| second.contains_key(*name))
            // Marks what an object can do; each has its own.
            .filter(|name| *name != "wafio_other_proto")
            .map(String::as_str)
            .collect();
        let mut listed = shared.to_vec();
        listed.sort_unstable();
        assert_eq!(both, listed);
        for name in shared {
            // The kernel would refuse the second object a map of another shape.
            assert_eq!(
                definition(&first[*name]),
                definition(&second[*name]),
                "{name}"
            );
        }
    }
}

#[test]
fn only_the_section_name_aya_does_not_know_changes() {
    let object = b"\0kprobe.multi\0kprobe/raw_sendmsg\0kprobe.multi.s\0kprobe.multi\0".to_vec();
    assert_eq!(
        known_sections(object),
        b"\0kprobe/multi\0kprobe/raw_sendmsg\0kprobe.multi.s\0kprobe/multi\0"
    );
}

#[test]
fn a_file_that_cannot_be_read_or_parsed_says_which() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("wafio_xdp.o");
    let missing = open(&path, &[], &[], None).unwrap_err();
    assert!(matches!(&missing, LoadError::Read { path: at, .. } if *at == path));
    fs::write(&path, b"not an object").unwrap();
    let broken = open(&path, &[], &[], None).unwrap_err();
    assert!(matches!(&broken, LoadError::Parse { path: at, .. } if *at == path));
}

#[test]
fn an_error_keeps_its_causes() {
    let cause = io::Error::other("no memory");
    let error = LoadError::Read {
        path: "a.o".into(),
        source: cause,
    };
    // The message names the cause already; it is not said twice.
    assert_eq!(chain(&error), "read a.o: no memory");
}

#[test]
fn a_verifier_log_keeps_its_last_lines() {
    let log: String = (0..40).map(|line| format!("line {line}\n")).collect();
    let kept = tail(&log);
    assert!(
        kept.starts_with("line 30\n") && kept.ends_with("line 39"),
        "{kept}"
    );
    let long = "é".repeat(LOG_BYTES);
    assert!(tail(&long).len() <= LOG_BYTES);
    assert_eq!(tail(""), "");
}

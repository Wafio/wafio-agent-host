use super::*;

/// A version 2 file: UTC+7:07:12 at first, UTC+7 from `change` on.
fn zone_file(change: i64) -> Vec<u8> {
    let header = |times: u32, types: u32| {
        let mut header = b"TZif2".to_vec();
        header.resize(20, 0);
        for count in [0, 0, 0, times, types, 0] {
            header.extend(u32::to_be_bytes(count));
        }
        header
    };
    let kind = |offset: i32| [&offset.to_be_bytes()[..], &[0, 0]].concat();
    let mut file = header(0, 1);
    file.extend(kind(0));
    file.extend(header(1, 2));
    file.extend(change.to_be_bytes());
    file.push(1);
    file.extend(kind(25_632));
    file.extend(kind(25_200));
    file
}

#[test]
fn a_zone_file_gives_the_local_time() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("zone");
    std::fs::write(&path, zone_file(1000)).unwrap();
    let zone = Zone::load(Some(&path));
    assert_eq!(zone.local(999).to_string(), "1970/01/01 07:23:51");
    assert_eq!(zone.local(1000).to_string(), "1970/01/01 07:16:40");

    // Cut short anywhere, it is UTC or the whole file, never a panic.
    let whole = zone_file(1000);
    for end in 0..whole.len() {
        std::fs::write(&path, &whole[..end]).unwrap();
        Zone::load(Some(&path)).local(0);
    }
    std::fs::write(
        &path,
        b"not a zone file, but long enough to hold a header of one",
    )
    .unwrap();
    assert_eq!(
        Zone::load(Some(&path)).local(0).to_string(),
        "1970/01/01 00:00:00"
    );
}

#[test]
fn dates_cross_leap_days_and_years() {
    let utc = Zone::load(None);
    let at = |unix| utc.local(unix).to_string();
    assert_eq!(at(951_825_599), "2000/02/29 11:59:59");
    assert_eq!(at(1_735_689_599), "2024/12/31 23:59:59");
    assert_eq!(at(1_735_689_600), "2025/01/01 00:00:00");
    assert_eq!(at(-1), "1969/12/31 23:59:59");
}

#[test]
fn a_line_carries_the_mark_of_the_module_that_logs() {
    let firewall = "wafio_host_firewall::handle";
    assert_eq!(mark(firewall, "eBPF stopped"), "[ebpf] ");
    assert_eq!(mark("wafio_host_bpf::trace_maps", "loaded"), "[trace] ");
    assert_eq!(mark("wafio_host_bpf::loader::firewall", "armed"), "[ebpf] ");
    assert_eq!(
        mark("wafio_host_enforce::kill", "userspace kill"),
        "[trace] "
    );
    assert_eq!(mark(firewall, "[ebpf-grpc] stream ended"), "");
    // Operators find this one by its first words.
    assert_eq!(mark("wafio_host_bpf::sizing", "eBPF map sizing:"), "");
    assert_eq!(mark("wafio_host_agent::run", "agent http listening"), "");
}

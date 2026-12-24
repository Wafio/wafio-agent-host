//! What the kernel tells about this process's BPF descriptors in `/proc/self/fdinfo`, which aya does not read.

use std::fs;

/// The types of program the trace object holds: kprobe, tracepoint, raw tracepoint, fentry and fexit.
const TRACING_TYPES: [u32; 4] = [2, 5, 17, 26];

fn descriptors() -> impl Iterator<Item = String> {
    fs::read_dir("/proc/self/fdinfo")
        .into_iter()
        .flatten()
        .filter_map(|entry| fs::read_to_string(entry.ok()?.path()).ok())
}

fn field(info: &str, name: &str) -> Option<u64> {
    info.lines().find_map(|line| {
        let value = line.strip_prefix(name)?.strip_prefix(':')?;
        value.trim().parse().ok()
    })
}

/// The interface index of the link with that id, 0 once the kernel took it off. `None` for a link that is not listed.
pub(crate) fn link_ifindex(id: u32) -> Option<u32> {
    descriptors()
        .find_map(|info| (field(&info, "link_id")? == u64::from(id)).then(|| ifindex_of(&info))?)
}

fn ifindex_of(info: &str) -> Option<u32> {
    field(info, "ifindex")?.try_into().ok()
}

/// Runs of the tracing programs that the kernel left out. It counts them from Linux 5.12 on, most from 6.7 on.
pub(crate) fn skipped_runs() -> u64 {
    skipped_in(descriptors())
}

fn skipped_in(descriptors: impl Iterator<Item = String>) -> u64 {
    let tracing = |info: &String| {
        field(info, "prog_type").is_some_and(|kind| TRACING_TYPES.map(u64::from).contains(&kind))
    };
    descriptors
        .filter(tracing)
        .filter_map(|info| field(&info, "recursion_misses"))
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    const XDP_LINK: &str = "pos:\t0\nflags:\t02000000\nlink_type:\txdp\nlink_id:\t7\nprog_tag:\tabc\nprog_id:\t42\n\
                            ifindex:\t0\n";

    #[test]
    fn a_link_says_which_interface_it_is_on() {
        assert_eq!(field(XDP_LINK, "link_id"), Some(7));
        assert_eq!(ifindex_of(XDP_LINK), Some(0));
        assert_eq!(ifindex_of("link_type:\tperf\nlink_id:\t7\n"), None);
        // `ifindex` must not match inside another name.
        assert_eq!(ifindex_of("netns_ifindex:\t3\n"), None);
    }

    #[test]
    fn only_the_skipped_runs_of_tracing_programs_count() {
        let program = |kind, misses| format!("prog_type:\t{kind}\nrecursion_misses:\t{misses}\n");
        let others = [program(6, 100), program(29, 100), XDP_LINK.to_owned()];
        let tracing = [program(2, 1), program(5, 2), program(17, 3), program(26, 4)];
        assert_eq!(skipped_in(others.into_iter().chain(tracing)), 10);
    }
}

use std::collections::{BTreeMap, BTreeSet};

use super::*;

const TRACE_C: &str = include_str!("../../../../internal/ebpf/bpf/wafio_trace.c");
const LSM_C: &str = include_str!("../../../../internal/ebpf/bpf/wafio_lsm.c");

/// Program name to section, for every section of `source` that starts with one of `kinds`.
fn programs<'a>(source: &'a str, kinds: &[&str]) -> BTreeMap<&'a str, &'a str> {
    let mut programs = BTreeMap::new();
    let mut lines = source.lines();
    while let Some(line) = lines.next() {
        let Some(section) = line.strip_prefix("SEC(\"") else {
            continue;
        };
        let section = section.split('"').next().unwrap();
        if !kinds.iter().any(|kind| section.starts_with(kind)) {
            continue;
        }
        let declaration = lines.next().unwrap().trim_start_matches("int ");
        let declaration = declaration.trim_start_matches("BPF_PROG(");
        let name = declaration.split(['(', ',']).next().unwrap();
        assert!(programs.insert(name, section).is_none(), "{name} twice");
    }
    programs
}

/// The text of one function, from its name to the closing brace.
fn function<'a>(source: &'a str, name: &str) -> &'a str {
    let start = source.find(&format!("int {name}(")).unwrap();
    let length = source[start..].find("\n}").unwrap();
    &source[start..start + length]
}

/// The function a program passes its syscall arguments to.
fn body_of<'a>(source: &'a str, program: &str) -> &'a str {
    let text = function(source, program);
    let call = text.split_once("return ").unwrap().1;
    let (body, arguments) = call.split_once('(').unwrap();
    assert!(
        arguments.starts_with("a,") || arguments.starts_with("a)"),
        "{program}"
    );
    body
}

fn probe_of(name: &str) -> &'static TraceProbe {
    TRACE_PROBES
        .iter()
        .find(|probe| probe.name == name)
        .unwrap()
}

#[test]
fn every_tracepoint_program_of_the_object_has_its_probe() {
    let in_source = programs(TRACE_C, &["tracepoint/", "raw_tracepoint/"]);
    let in_table: BTreeMap<String, String> = TRACE_PROBES
        .iter()
        .map(|probe| {
            let section = match probe.hook {
                Hook::RawSched => format!("raw_tracepoint/{}", probe.name),
                hook => format!("tracepoint/{}/{}", hook.group(), probe.name),
            };
            (probe.program(), section)
        })
        .collect();
    assert_eq!(in_table.len(), TRACE_PROBES.len(), "a probe twice");
    let in_source: BTreeMap<String, String> = in_source
        .iter()
        .map(|(name, section)| ((*name).to_owned(), (*section).to_owned()))
        .collect();
    assert_eq!(in_source, in_table);
    for probe in &TRACE_PROBES {
        assert!(!probe.may_be_absent || probe.optional, "{}", probe.name);
    }
}

#[test]
fn maintenance_probes_emit_no_event() {
    let maintenance: Vec<&str> = TRACE_PROBES
        .iter()
        .filter(|probe| probe.maintenance)
        .map(|probe| {
            assert!(probe.optional, "{}", probe.name);
            let text = function(TRACE_C, &probe.program());
            assert!(!text.contains("new_event") && !text.contains("submit_event"));
            probe.name
        })
        .collect();
    assert_eq!(
        maintenance,
        ["sys_exit_setuid", "sys_exit_setreuid", "sys_exit_setresuid"]
    );
}

#[test]
fn file_syscalls_are_optional_and_the_core_ones_are_not() {
    for syscall in [
        "open",
        "creat",
        "openat2",
        "unlink",
        "rename",
        "renameat",
        "chmod",
        "fchmodat2",
    ] {
        let probe = probe_of(&format!("sys_enter_{syscall}"));
        assert!(probe.optional, "{syscall}");
        assert_eq!(probe.may_be_absent, syscall != "openat2", "{syscall}");
    }
    for core in ["sys_enter_openat", "sys_enter_execve", "sys_enter_connect"] {
        assert!(!probe_of(core).optional, "{core}");
    }
}

#[test]
fn the_exit_side_of_the_protected_set_attaches_before_fork() {
    let at = |name| TRACE_PROBES.iter().position(|probe| probe.name == name);
    let fork = at("sched_process_fork").unwrap();
    for name in [
        "sched_process_exec",
        "sched_process_exit",
        "sys_exit_setuid",
        "sys_exit_setreuid",
        "sys_exit_setresuid",
    ] {
        assert!(at(name).unwrap() < fork, "{name}");
    }
}

#[test]
fn the_twins_are_the_syscalls_with_user_strings() {
    let copies = [
        "execve",
        "execveat",
        "openat",
        "openat2",
        "open",
        "creat",
        "unlinkat",
        "unlink",
        "renameat2",
        "renameat",
        "rename",
        "fchmodat",
        "fchmodat2",
        "chmod",
        "fchownat",
        "finit_module",
        "init_module",
        "mount",
        "umount",
        "memfd_create",
    ];
    for probe in &TRACE_PROBES {
        let wanted = probe.name.starts_with("sys_enter_") && copies.contains(&probe.syscall_name());
        assert_eq!(probe.kprobe_twin, wanted, "{}", probe.name);
    }
}

#[test]
fn twins_of_the_object_run_the_body_of_their_tracepoint() {
    let twins = programs(TRACE_C, &["kprobe/"]);
    let marked: BTreeSet<String> = TRACE_PROBES
        .iter()
        .filter(|probe| probe.kprobe_twin)
        .map(TraceProbe::twin_program)
        .collect();
    let written: BTreeSet<String> = twins.keys().map(|name| (*name).to_owned()).collect();
    assert_eq!(written, marked);
    for probe in TRACE_PROBES.iter().filter(|probe| probe.kprobe_twin) {
        let twin = probe.twin_program();
        assert_eq!(
            twins[twin.as_str()],
            format!("kprobe/sys_{}", probe.syscall_name())
        );
        assert!(function(TRACE_C, &twin).contains("TRACE_KSYSCALL_ARGS(a, ctx);"));
        assert_eq!(body_of(TRACE_C, &twin), body_of(TRACE_C, &probe.program()));
    }
    assert!(TRACE_C.lines().any(|line| line == "#if TRACE_KSYSCALL"));
}

#[test]
fn twins_are_chosen_where_the_tracepoint_copies_user_strings() {
    let all = |_: &str| true;
    let chosen = kprobe_symbols("x86_64", all, |_, name| name != "sys_enter_openat2");
    assert_eq!(chosen.len(), 19);
    assert_eq!(chosen["sys_enter_openat"], "__x64_sys_openat");
    assert_eq!(chosen["sys_enter_umount"], "__x64_sys_umount");
    assert!(!chosen.contains_key("sys_enter_openat2"));

    assert!(kprobe_symbols("x86_64", all, |_, _| false).is_empty());
    assert!(kprobe_symbols("aarch64", all, |_, _| true).is_empty());
    let without_twins = |program: &str| !program.starts_with("trace_ksys_");
    assert!(kprobe_symbols("x86_64", without_twins, |_, _| true).is_empty());
}

#[test]
fn reads_whether_a_tracepoint_copies_user_memory() {
    let openat_7_0 = "name: sys_enter_openat\nformat:\n\
        \tfield:const char * filename;\toffset:24;\tsize:8;\tsigned:0;\n\
        \tfield:__data_loc char[] __filename_val;\toffset:48;\tsize:4;\tsigned:0;\n";
    let openat_6_8 = "\tfield:const char * filename;\toffset:24;\tsize:8;\tsigned:0;\n";
    // A `__data_loc` field that is not a copy of user memory.
    let fork_6_16 = "\tfield:__data_loc char[] parent_comm;\toffset:8;\tsize:4;\tsigned:0;\n";
    assert!(format_copies_user(openat_7_0));
    for format in [openat_6_8, fork_6_16, ""] {
        assert!(!format_copies_user(format), "{format:?}");
    }
}

#[test]
fn opens_wait_for_their_result_only_with_every_exit_probe() {
    let all: Vec<&str> = TRACE_PROBES.iter().map(|probe| probe.name).collect();
    let pair = ["sys_enter_openat", "sys_exit_openat"];
    for (attached, ready) in [
        (&[][..], false),
        (&pair[..], true),
        (&all[..], true),
        (&["sys_enter_openat"], false),
        (
            &["sys_enter_openat", "sys_exit_openat", "sys_enter_openat2"],
            false,
        ),
        (&["sys_exit_openat"], false),
        (
            &["sys_enter_openat", "sys_exit_openat", "sys_exit_creat"],
            true,
        ),
        (&["sys_enter_execve", "sys_exit_execve"], false),
    ] {
        let names: Vec<String> = attached.iter().map(|name| (*name).to_owned()).collect();
        assert_eq!(open_results_ready(&names), ready, "{attached:?}");
    }
    for syscall in ["openat", "openat2", "open", "creat"] {
        assert!(
            probe_of(&format!("sys_exit_{syscall}")).optional,
            "{syscall}"
        );
    }
}

#[test]
fn children_inherit_protection_only_with_exec_and_exit() {
    let attached = |names: &[&str]| {
        let names: Vec<String> = names.iter().map(|name| (*name).to_owned()).collect();
        protection_inherited(&names)
    };
    assert!(attached(&["sched_process_exec", "sched_process_exit"]));
    assert!(!attached(&["sched_process_exec", "sched_process_fork"]));
    assert!(!attached(&["sched_process_exit"]));
}

#[test]
fn every_program_of_the_lsm_object_has_its_hook() {
    let in_source: BTreeMap<&str, &str> = programs(LSM_C, &["lsm/"])
        .into_iter()
        .map(|(name, section)| (name, section.trim_start_matches("lsm/")))
        .collect();
    let in_table: BTreeMap<&str, &str> = LSM_PROGRAMS.into_iter().collect();
    assert_eq!(in_table.len(), LSM_PROGRAMS.len(), "a program twice");
    assert_eq!(in_source, in_table);
    assert_eq!(lsm_hook("wafio_lsm_create"), Some("path_mknod"));
    assert_eq!(lsm_hook("trace_sys_enter_openat"), None);
}

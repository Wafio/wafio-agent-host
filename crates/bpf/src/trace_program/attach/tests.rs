use std::{io, path::PathBuf};

use super::*;

fn probe(name: &str) -> &'static TraceProbe {
    TRACE_PROBES
        .iter()
        .find(|probe| probe.name == name)
        .unwrap()
}

fn not_found(kind: io::ErrorKind) -> ProgramError {
    TracePointError::FileError {
        filename: PathBuf::from("/sys/kernel/tracing/events/syscalls/sys_enter_open/id"),
        io_error: kind.into(),
    }
    .into()
}

#[test]
fn a_missing_maintenance_program_is_not_a_failed_probe() {
    let mut run = Run::default();

    for name in ["sys_exit_setuid", "sys_exit_setreuid", "sys_exit_setresuid"] {
        run.missing_program(probe(name), None);
    }

    assert_eq!(run.missing, BTreeMap::new());
    assert_eq!(run.absent, 3);
}

#[test]
fn a_rejected_program_and_a_missing_event_program_fail() {
    let mut run = Run::default();

    run.missing_program(probe("sys_exit_setuid"), Some("Invalid argument"));
    run.missing_program(probe("sys_enter_kill"), None);

    assert_eq!(run.absent, 0);
    assert_eq!(
        run.missing["sys_exit_setuid"],
        "rejected at load, object loaded without it: Invalid argument"
    );
    assert_eq!(
        run.missing["sys_enter_kill"],
        "program missing from BPF object"
    );
}

#[test]
fn only_a_tracepoint_that_may_be_absent_and_is_counts_as_absent() {
    let mut run = Run::default();

    let failure = |kind| Failure::of(&not_found(kind));
    run.failed(probe("sys_enter_open"), &failure(io::ErrorKind::NotFound));
    run.failed(
        probe("sys_enter_open"),
        &failure(io::ErrorKind::PermissionDenied),
    );
    run.failed(probe("sys_enter_execve"), &failure(io::ErrorKind::NotFound));

    assert_eq!(run.absent, 1);
    let missing: Vec<&String> = run.missing.keys().collect();
    assert_eq!(missing, ["sys_enter_execve", "sys_enter_open"]);
}

#[test]
fn the_report_counts_the_probes_this_kernel_is_expected_to_have() {
    let mut run = Run {
        absent: 2,
        ..Run::default()
    };
    for name in [
        "sys_enter_openat",
        "sys_exit_openat",
        "sched_process_exec",
        "sched_process_exit",
    ] {
        run.attached(probe(name), Box::new(()));
    }

    let (links, report) = run.finish();

    assert_eq!(links._links.len(), 4);
    assert_eq!(report.expected, TRACE_PROBES.len() - 2);
    assert!(report.open_results);
    assert!(report.protection_inherited);
}

#[test]
fn a_probe_with_two_hooks_of_one_name_is_known_by_its_label() {
    let late = TRACE_PROBES
        .iter()
        .find(|probe| probe.label() == "sched_process_exec_late")
        .unwrap();
    let mut run = Run::default();

    run.missing_program(late, None);
    run.attached(probe("sched_process_exec"), Box::new(()));

    assert_eq!(
        run.missing.keys().collect::<Vec<_>>(),
        ["sched_process_exec_late"]
    );
    assert_eq!(run.attached, ["sched_process_exec"]);
}

use wafio_host_bpf::fake::{FakeMap, trace_maps};

use super::*;

fn attach(open_results: bool, probes: &[&str]) -> TraceAttachReport {
    TraceAttachReport {
        open_results,
        attached: probes.iter().map(|&probe| probe.to_owned()).collect(),
        ..TraceAttachReport::default()
    }
}

#[test]
fn the_kernel_holds_a_call_only_with_its_exit_probes() {
    let control = FakeMap::<u32, TraceOpenCtl>::array(1);
    let mut maps = trace_maps().runtime;
    maps.open_ctl = Some(control.clone().boxed());
    let armed = || {
        let ctl = control.entries()[0].1;
        (ctl.defer, ctl.late)
    };
    let late = ["sys_enter_unlink", "sys_exit_unlink", EXEC_DONE];
    assert!(!arm(&mut maps, &attach(false, &[])));
    assert_eq!(armed(), (0, 0));
    assert!(arm(&mut maps, &attach(true, &[])));
    assert_eq!(armed(), (1, 0));
    assert!(!arm(&mut maps, &attach(false, &late)));
    assert_eq!(armed(), (0, 1));
    assert!(arm(&mut maps, &attach(true, &late)));
    assert_eq!(armed(), (1, 1));
    maps.open_ctl = None;
    assert!(!arm(&mut maps, &attach(true, &late)));
}

#[test]
fn one_missing_probe_turns_late_paths_off() {
    let ready = |probes: &[&str]| late_ready(&attach(false, probes).attached);
    assert!(ready(&["sys_enter_execve", "sys_exit_execve", EXEC_DONE]));
    assert!(!ready(&["sys_enter_execve", "sys_exit_execve"]));
    assert!(!ready(&[EXEC_DONE]));
    assert!(!ready(&[
        "sys_enter_chmod",
        "sys_exit_chmod",
        "sys_enter_chown",
        EXEC_DONE
    ]));
}

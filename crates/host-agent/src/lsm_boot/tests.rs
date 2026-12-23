use super::*;

#[test]
fn the_kernel_list_decides_whether_to_attach() {
    let plan = plan_lsm(Ok("lockdown,capability,landlock,yama,apparmor".to_owned()));
    assert!(
        !plan.attach && plan.state == LsmState::KernelLacksBpf,
        "{plan:?}"
    );
    let note = plan.note.unwrap();
    assert!(
        note.contains("active LSMs: lockdown,capability,landlock,yama,apparmor;"),
        "{note}"
    );

    let plan = plan_lsm(Ok("lockdown,capability,bpf\n".to_owned()));
    assert!(plan.attach && plan.state == LsmState::Active, "{plan:?}");
    assert_eq!(plan.note, None);

    let plan = plan_lsm(Err(io::Error::other("no securityfs")));
    assert!(
        plan.attach && plan.state == LsmState::Unverified,
        "{plan:?}"
    );
    assert!(plan.note.unwrap().contains("no securityfs"));
}

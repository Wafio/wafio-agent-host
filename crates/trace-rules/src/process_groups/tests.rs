use super::*;

#[test]
fn a_write_is_one_step_louder_than_a_read() {
    let group = ProcessGroup::Unknown;
    assert_eq!(
        group.expected_severity(Tier::Normal, true, 0),
        Severity::Info
    );
    assert_eq!(
        group.expected_severity(Tier::NetworkConfig, false, 0),
        Severity::Low
    );
    assert_eq!(
        group.expected_severity(Tier::NetworkConfig, true, 0),
        Severity::Medium
    );
    assert_eq!(
        group.expected_severity(Tier::Credential, true, 0),
        Severity::Critical
    );
}

#[test]
fn a_credential_file_in_the_hands_of_a_user_is_critical_for_every_program() {
    let group = ProcessGroup::AuthDaemon;
    assert_eq!(
        group.expected_severity(Tier::Credential, false, 0),
        Severity::Low
    );
    assert_eq!(
        group.expected_severity(Tier::Credential, false, 1000),
        Severity::Critical
    );
}

#[test]
fn names_the_golden_table_does_not_hold() {
    for (comm, group) in [
        ("systemd-journald", ProcessGroup::InitSystem),
        ("wafio-host-agent", ProcessGroup::Monitoring),
        ("unknown-command", ProcessGroup::Unknown),
    ] {
        assert_eq!(ProcessGroup::of(comm), group, "{comm}");
    }
}

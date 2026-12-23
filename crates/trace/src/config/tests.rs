use super::*;

#[test]
fn the_initial_config_traces_every_kind_of_every_process_but_the_agent() {
    let kernel = for_kernel(&initial(), 4321);
    assert_eq!(
        (kernel.enabled, kernel.event_mask_lo, kernel.min_severity),
        (1, u32::MAX, 0)
    );
    assert_eq!((kernel.filter_own_pid, kernel.agent_pid), (1, 4321));
    let read = from_kernel(&kernel);
    assert_eq!(read.event_types.len(), EVENT_KINDS.len());
    assert_eq!(read.event_types.first().map(String::as_str), Some("execve"));
    assert_eq!(read.min_severity, "info");
}

#[test]
fn the_agent_keeps_its_pid_without_the_self_filter() {
    let config = TraceConfig {
        enabled: false,
        filter_self: false,
        min_severity: "HIGH".into(),
        event_types: vec!["connect".into(), "execve".into()],
        ..TraceConfig::default()
    };
    let kernel = for_kernel(&config, 9);
    assert_eq!(
        (kernel.enabled, kernel.filter_own_pid, kernel.agent_pid),
        (0, 0, 9)
    );
    assert_eq!((kernel.event_mask_lo, kernel.min_severity), (0b1001, 3));
    let read = from_kernel(&kernel);
    assert_eq!(read.event_types, ["execve", "connect"]);
    assert_eq!(
        (read.min_severity.as_str(), read.filter_self),
        ("high", false)
    );
}

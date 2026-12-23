use super::*;

#[test]
fn derived_names_follow_the_prefixes_and_directories() {
    assert_eq!(HOST_AGENT_BINARY, format!("{BINARY_PREFIX}-host-agent"));
    assert_eq!(
        HOST_AGENT_UNIT,
        format!("{SERVICE_PREFIX}-host-agent.service")
    );
    assert_eq!(
        HOST_AGENT_STATE_DIR,
        format!("/var/lib/{SERVICE_PREFIX}-host-agent")
    );
    assert_eq!(HOST_AGENT_ENV_FILE, format!("{CONFIG_DIR}/host-agent.env"));
    assert_eq!(RUN_DIR, format!("/run/{SERVICE_PREFIX}"));
    assert_eq!(HOST_AGENT_TOKEN_FILE, format!("{RUN_DIR}/host-agent.token"));
    assert_eq!(
        FIREWALL_STATE_FILE,
        format!("{HOST_AGENT_STATE_DIR}/firewall-last-good.json")
    );
    assert_eq!(
        FIREWALL_STATE_FALLBACK_FILE,
        "/run/wafio-host-agent/firewall-last-good.json"
    );
    assert_eq!(
        FIREWALL_STATE_SHARED_FILE,
        format!("{RUN_DIR}/host-agent-firewall-last-good.json")
    );
    assert_eq!(SECURITY_DATA_DIR, format!("{CONFIG_DIR}/security-data"));
    assert_eq!(BPF_PIN_DIR, format!("/sys/fs/bpf/{SERVICE_PREFIX}"));
    assert_eq!(MARKER, format!("wafio-brand-id={ID};"));
}

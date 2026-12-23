//! The names of the agent on a host: product name, binary, unit, directories, environment prefix.
//!
//! Every name is a constant (`CONFIG_DIR`) and a macro with the same value as a literal (`config_dir!()`), for `concat!` in a
//! constant or a clap attribute.

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

macro_rules! names {
    ($dollar:tt $($(#[$doc:meta])* $constant:ident $name:ident $value:literal;)*) => {
        $(
            $(#[$doc])*
            pub const $constant: &str = $value;
            #[macro_export]
            macro_rules! $name {
                () => {
                    $value
                };
            }
        )*
    };
}

names! { $
    ID id "wafio";
    PRODUCT_NAME product_name "WAFio";
    SHORT_NAME short_name "WAFio";
    BINARY_PREFIX binary_prefix "wafio";
    SERVICE_PREFIX service_prefix "wafio";
    CONFIG_DIR config_dir "/etc/wafio";
    STATE_DIR state_dir "/var/lib/wafio";
    LOG_DIR log_dir "/var/log/wafio";
    ENV_PREFIX env_prefix "WAFIO";
    DOWNLOAD_HOST download_host "wafio.cloud";
    HOST_AGENT_BINARY host_agent_binary "wafio-host-agent";
    HOST_AGENT_UNIT host_agent_unit "wafio-host-agent.service";
    HOST_AGENT_STATE_DIR host_agent_state_dir "/var/lib/wafio-host-agent";
    /// The environment file the unit reads; `lsm enable` writes to it.
    HOST_AGENT_ENV_FILE host_agent_env_file "/etc/wafio/host-agent.env";
    RUN_DIR run_dir "/run/wafio";
    HOST_AGENT_TOKEN_FILE host_agent_token_file "/run/wafio/host-agent.token";
    FIREWALL_STATE_FILE firewall_state_file "/var/lib/wafio-host-agent/firewall-last-good.json";
    /// Used when the state directory cannot be written; gone after a reboot.
    FIREWALL_STATE_FALLBACK_FILE firewall_state_fallback_file "/run/wafio-host-agent/firewall-last-good.json";
    /// Where units without a directory of their own keep the record; `RUN_DIR` is used by other units too.
    FIREWALL_STATE_SHARED_FILE firewall_state_shared_file "/run/wafio/host-agent-firewall-last-good.json";
    SECURITY_DATA_DIR security_data_dir "/etc/wafio/security-data";
    BPF_PIN_DIR bpf_pin_dir "/sys/fs/bpf/wafio";
    LSM_GRUB_DROP_IN lsm_grub_drop_in "/etc/default/grub.d/99-wafio-bpf-lsm.cfg";
}

/// The release checks read the brand of a binary from this text, so the agent's entry point must use it.
pub static MARKER: &str = concat!("wafio-brand-id=", id!(), ";");

/// `env_key!("GRPC_SERVER")` is `"WAFIO_GRPC_SERVER"`, as a literal.
#[macro_export]
macro_rules! env_key {
    ($name:literal) => {
        concat!($crate::env_prefix!(), "_", $name)
    };
}

#[cfg(test)]
mod tests;

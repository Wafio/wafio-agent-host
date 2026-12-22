//! Used from another crate, as the binary does: `env_key!` names a macro of this crate by path.

use wafio_host_brand::{HOST_AGENT_ENV_FILE, config_dir, env_key};

#[test]
fn macros_are_literals_that_concat_takes() {
    const KEY: &str = env_key!("GRPC_SERVER");
    const FILE: &str = concat!(config_dir!(), "/host-agent.env");
    assert_eq!(KEY, "WAFIO_GRPC_SERVER");
    assert_eq!(FILE, HOST_AGENT_ENV_FILE);
}

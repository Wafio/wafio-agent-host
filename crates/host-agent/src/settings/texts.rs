//! The text settings that have a variable behind them, and what to warn about in them.

use wafio_host_brand::{env_key, host_agent_token_file};

use super::Env;
use crate::cli::Values;

const RETIRED_KEY: &str = concat!(
    "WARNING: the agent API key (--agent-api-key, ",
    env_key!("AGENT_API_KEY"),
    ") is no longer used and is ignored; remove it"
);

const RETIRED_KEY_ONLY: &str = concat!(
    "WARNING: only the retired agent API key is set: the control plane accepts only a host key; create one in the \
     dashboard (Hosts, Add host), set ",
    env_key!("HOST_KEY"),
    " or --host-key, and configure the gRPC stream (--grpc-server and the three mTLS files)"
);

const NO_PUSH: &str = "WARNING: a server URL is configured, but telemetry is no longer pushed over HTTP: it needs \
                       --grpc-server and the three mTLS files";

const GRPC_INCOMPLETE: &str = "WARNING: grpc-server configured but missing grpc-client-cert, grpc-client-key or \
                               grpc-ca-cert; gRPC disabled";

pub(super) const BAD_REQUIRE_HTTPS: &str = concat!(
    "WARNING: ",
    env_key!("SERVER_REQUIRE_HTTPS"),
    " is not a boolean; the setting has no effect any more and is ignored"
);

pub(super) const NO_PROXY_SUPPORT: &str = "WARNING: HTTPS_PROXY is set, but the agent connects to the control plane \
                                           directly, not through the proxy";

/// An empty flag counts as not given.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Texts {
    pub(super) server_url: String,
    pub(super) host_key: String,
    pub(super) agent_api_key: String,
    pub(super) agent_name: String,
    pub(super) grpc_server: String,
    pub(super) grpc_server_name: String,
    pub(super) grpc_client_cert: String,
    pub(super) grpc_client_key: String,
    pub(super) grpc_ca_cert: String,
    pub(super) token_file: String,
    pub(super) token_group: String,
    pub(super) jail_token_group: String,
}

impl Texts {
    pub(super) fn read(flags: &Values, env: Env<'_>) -> Self {
        let text = |flag: &str, variable: &str| match flags.text(flag) {
            Some(value) if !value.is_empty() => value.to_owned(),
            _ => env(variable),
        };
        let token_file = text("local-api-token-file", env_key!("LOCAL_API_TOKEN_FILE"));
        Self {
            server_url: text("server-url", env_key!("SERVER_URL")),
            host_key: text("host-key", env_key!("HOST_KEY")),
            agent_api_key: text("agent-api-key", env_key!("AGENT_API_KEY")),
            agent_name: text("agent-name", env_key!("AGENT_NAME")),
            grpc_server: text("grpc-server", env_key!("GRPC_SERVER")),
            grpc_server_name: text("grpc-server-name", env_key!("GRPC_SERVER_NAME")),
            grpc_client_cert: text("grpc-client-cert", env_key!("GRPC_CLIENT_CERT")),
            grpc_client_key: text("grpc-client-key", env_key!("GRPC_CLIENT_KEY")),
            grpc_ca_cert: text("grpc-ca-cert", env_key!("GRPC_CA_CERT")),
            token_file: if token_file.is_empty() {
                host_agent_token_file!().to_owned()
            } else {
                token_file
            },
            token_group: text("local-api-token-group", env_key!("LOCAL_API_TOKEN_GROUP")),
            jail_token_group: text(
                "local-api-jail-token-group",
                env_key!("LOCAL_API_JAIL_TOKEN_GROUP"),
            ),
        }
    }

    pub(super) fn grpc_configured(&self) -> bool {
        [
            &self.grpc_server,
            &self.grpc_client_cert,
            &self.grpc_client_key,
            &self.grpc_ca_cert,
        ]
        .iter()
        .all(|text| !text.is_empty())
    }

    pub(super) fn warnings(&self) -> Vec<&'static str> {
        let grpc = self.grpc_configured();
        let pushed_before = !grpc && !self.server_url.is_empty();
        let mut warnings = Vec::new();
        if !self.agent_api_key.is_empty() {
            warnings.push(if pushed_before && self.host_key.is_empty() {
                RETIRED_KEY_ONLY
            } else {
                RETIRED_KEY
            });
        }
        if pushed_before {
            warnings.push(NO_PUSH);
        }
        if !grpc && !self.grpc_server.is_empty() {
            warnings.push(GRPC_INCOMPLETE);
        }
        warnings
    }
}

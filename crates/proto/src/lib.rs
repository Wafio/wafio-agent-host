//! Generated types, client and server of the agent control protocol (`proto/agent/v1/agent_control.proto`).

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

mod redact;

pub mod agent {
    #[allow(clippy::all)]
    pub mod v1 {
        tonic::include_proto!("wafio.agent.v1");
    }
}

pub use agent::v1::agent_control_client::AgentControlClient;

#[cfg(test)]
mod tests;

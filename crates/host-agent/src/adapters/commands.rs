//! Hands what the control plane sends to its owner.

use std::net::SocketAddr;

use wafio_host_bundle::Bundles;
use wafio_host_control::BundleSink;
use wafio_host_model::Refusal;
use wafio_host_trace::TraceRuntime;
use wafio_host_trace_rules::{KillChains, StreamFilter, parse_kill_chains};

pub(crate) struct Commands {
    pub bundles: Bundles,
    pub tracing: Option<TraceRuntime>,
}

impl BundleSink for Commands {
    fn apply(&self, _command_id: &str, generation: i64, body: &[u8]) -> Result<(), Refusal> {
        self.bundles.apply(generation, body).map(drop)
    }

    /// Chains kill, so a message that cannot be read leaves none in force.
    fn kill_chains(&self, body: &[u8]) {
        let Some(tracing) = &self.tracing else {
            return;
        };
        let KillChains { chains, dropped } = parse_kill_chains(body).unwrap_or_else(|error| {
            tracing::warn!(
                "[ebpf-grpc] correlation enforcement refused, no kill chain runs: {error}"
            );
            KillChains::default()
        });
        if dropped > 0 {
            tracing::warn!(
                "[ebpf-grpc] correlation enforcement: {dropped} kill chains this agent cannot read left out, {} run",
                chains.len()
            );
        }
        tracing.set_kill_chains(chains);
    }

    fn forward_filter(&self, filter: StreamFilter) {
        if let Some(tracing) = &self.tracing {
            tracing.set_forward_filter(filter);
        }
    }

    fn policy_source(&self) -> Vec<u8> {
        serde_json::to_vec(&self.bundles.policy_source()).unwrap_or_default()
    }

    fn pin_control_plane(&self, endpoints: &[SocketAddr]) -> Vec<SocketAddr> {
        self.bundles.pin_control_plane(endpoints)
    }

    fn save_control_plane(&self, verified: &[SocketAddr]) -> Vec<SocketAddr> {
        self.bundles.save_control_plane(verified)
    }
}

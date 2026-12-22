//! Accepts connections, with a cap on their number and on the time a request may take.

#![allow(
    unused_variables,
    dead_code,
    reason = "stub: remove with the first real body"
)]

use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use wafio_host_enforce::Enforcer;
use wafio_host_firewall::Firewall;
use wafio_host_trace::TraceRuntime;

use crate::{LocalToken, ServeError};

/// The parts that run. The routes of a missing one answer 503.
#[derive(Clone, Default)]
pub struct Services {
    pub firewall: Option<Firewall>,
    pub trace: Option<TraceRuntime>,
    pub enforcer: Option<Enforcer>,
}

/// Runs until `stop`, which also ends the open event streams.
pub async fn serve(
    listener: TcpListener,
    token: LocalToken,
    services: Services,
    stop: CancellationToken,
) -> Result<(), ServeError> {
    todo!()
}

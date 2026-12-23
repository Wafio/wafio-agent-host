//! Joins the crates: each trait of `bundle` and `control` over the parts that run.

mod bundle;
mod commands;
#[cfg(test)]
pub(crate) mod fakes;
mod report;
mod telemetry;
#[cfg(test)]
mod tests;

use wafio_host_enforce::Enforcer;
use wafio_host_firewall::Firewall;
use wafio_host_trace::TraceRuntime;

pub(crate) use commands::Commands;
pub(crate) use report::{DataFiles, Reports};

/// The parts that started. Clones share them.
#[derive(Clone, Default)]
pub(crate) struct Parts {
    pub firewall: Option<Firewall>,
    /// Why the firewall does not run although it was asked for; its status carries this to the dashboard.
    pub firewall_failure: Option<String>,
    pub tracing: Option<Tracing>,
}

#[derive(Clone)]
pub(crate) struct Tracing {
    pub runtime: TraceRuntime,
    pub enforcer: Enforcer,
}

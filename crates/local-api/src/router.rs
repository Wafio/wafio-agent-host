//! Finds the handler of a method and path, for a request whose token was checked.

use std::sync::Arc;

use hyper::{Method, StatusCode};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use wafio_host_enforce::Enforcer;

use crate::{
    LocalToken, firewall_changes as changes, firewall_reads as reads,
    refusals::Refusals,
    request::Query,
    response::Answer,
    sources::{HostFirewall, Tracer},
    trace_routes,
};

/// Event streams open at once.
pub(crate) const MAX_STREAMS: usize = 16;

/// What the handlers of one server share.
pub(crate) struct Api<F, T> {
    pub token: LocalToken,
    pub jail_token: Option<LocalToken>,
    pub refusals: Refusals,
    pub firewall: Option<F>,
    pub trace: Option<T>,
    pub enforcer: Option<Enforcer>,
    pub streams: Arc<Semaphore>,
    pub stop: CancellationToken,
}

/// An authorised request with its body read.
pub(crate) struct Call<'a> {
    pub method: &'a Method,
    pub path: &'a str,
    pub query: Query<'a>,
    pub body: &'a [u8],
}

/// Every route but the stream. Blocking: the handlers read and write kernel maps.
pub(crate) fn route<F: HostFirewall, T: Tracer>(api: &Api<F, T>, call: &Call<'_>) -> Answer {
    let answer = if let Some(route) = call.path.strip_prefix("/api/ebpf/trace") {
        trace_routes::route(api, route, call)
    } else if let Some(route) = call.path.strip_prefix("/api/ebpf") {
        firewall(api.firewall.as_ref(), route, call)
    } else {
        Ok(Answer::empty(StatusCode::NOT_FOUND))
    };
    answer.unwrap_or_else(|refused| refused)
}

type Handler<F> = fn(&F, &Call<'_>) -> Result<Answer, Answer>;

fn firewall<F: HostFirewall>(
    firewall: Option<&F>,
    route: &str,
    call: &Call<'_>,
) -> Result<Answer, Answer> {
    let method = call.method.as_str();
    // These two answer before they ask whether the dataplane runs.
    match (method, route) {
        ("GET", "/status") => return Ok(reads::status(firewall)),
        ("POST", "/blocklist") => return changes::add_blocked(firewall, call.body),
        _ => {}
    }
    let handler: Handler<F> = match (method, route) {
        ("GET", "/metrics") => reads::metrics,
        ("GET", "/config") => reads::config,
        ("PUT", "/config") => changes::set_config,
        ("GET", "/blocklist") => reads::blocklist,
        ("DELETE", "/blocklist") => changes::remove_blocked,
        ("GET", "/allowlist") => reads::allowlist,
        ("POST", "/allowlist") => changes::add_allowed,
        ("DELETE", "/allowlist") => changes::remove_allowed,
        ("GET", "/geo/blocked") => reads::countries,
        ("PUT", "/geo/blocked") => changes::set_countries,
        ("GET", "/connections") => reads::connections,
        ("GET", "/bandwidth") => reads::bandwidth,
        ("GET", "/events") => reads::events,
        ("GET", "/port-policies") => reads::port_policies,
        ("POST", "/port-policies") => changes::add_port_policies,
        ("DELETE", "/port-policies") => changes::remove_port_policy,
        ("GET", "/port-policies/config") => reads::port_policy_config,
        ("PUT", "/port-policies/config") => changes::set_port_policy_config,
        ("GET", "/egress-blocklist") => reads::egress_blocklist,
        ("POST", "/egress-blocklist") => changes::add_egress_blocked,
        ("DELETE", "/egress-blocklist") => changes::remove_egress_blocked,
        _ => return Ok(Answer::empty(StatusCode::NOT_FOUND)),
    };
    handler(running(firewall)?, call)
}

/// The firewall of a route that needs the dataplane.
pub(crate) fn running<F: HostFirewall>(firewall: Option<&F>) -> Result<&F, Answer> {
    firewall
        .filter(|firewall| firewall.running())
        .ok_or_else(|| {
            Answer::coded(
                StatusCode::SERVICE_UNAVAILABLE,
                "eBPF dataplane is not running",
                "EBPF_NOT_RUNNING",
            )
        })
}

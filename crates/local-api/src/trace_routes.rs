//! The routes under `/api/ebpf/trace/`.

use std::sync::Arc;

use hyper::{Method, StatusCode};
use serde::Serialize;
use serde_json::json;
use wafio_host_enforce::Enforcer;
use wafio_host_model::trace::{Category, EVENT_KINDS, Severity};
use wafio_host_trace::{RecentQuery, TraceStatus};

use crate::{
    request::Query,
    response::Answer,
    router::{Api, Call},
    sources::Tracer,
};

const EVENTS: usize = 200;
const LOG_ROWS: usize = 200;

#[derive(Serialize)]
struct KindInfo {
    id: u32,
    name: &'static str,
    category: String,
    description: &'static str,
}

fn not_running() -> Answer {
    Answer::coded(
        StatusCode::SERVICE_UNAVAILABLE,
        "runtime tracing is not running",
        "TRACE_NOT_RUNNING",
    )
}

fn not_found() -> Answer {
    Answer::untyped(StatusCode::NOT_FOUND, r#"{"error":"not found"}"#)
}

/// The status without the filter, which is for the control plane.
pub(crate) fn status<T: Tracer>(trace: &T) -> TraceStatus {
    let mut status = trace.status();
    status.forward_filter = None;
    status.forward_filter_digest.clear();
    status
}

/// Borrows the records, which serialise behind an [`Arc`] only with a feature of serde.
pub(crate) fn borrowed<R>(records: &[Arc<R>]) -> Vec<&R> {
    records.iter().map(AsRef::as_ref).collect()
}

/// `route` is the path after `/api/ebpf/trace`.
pub(crate) fn route<F, T: Tracer>(
    api: &Api<F, T>,
    route: &str,
    call: &Call<'_>,
) -> Result<Answer, Answer> {
    let trace = || api.trace.as_ref().ok_or_else(not_running);
    let enforcer = || api.enforcer.as_ref().ok_or_else(not_running);
    if *call.method == Method::DELETE && route == "/enforcement-log" {
        enforcer()?.clear_log();
        return Ok(Answer::ok(&json!({ "status": "cleared" })));
    }
    if *call.method != Method::GET {
        return Err(not_found());
    }
    let events_of = |category| Ok(events(trace()?, call.query, category));
    match route {
        "/status" => Ok(Answer::ok(&status(trace()?))),
        "/config" => trace()?
            .config()
            .map(|config| Answer::ok(&config))
            .map_err(|error| Answer::error(StatusCode::INTERNAL_SERVER_ERROR, error)),
        "/events" => events_of(None),
        "/events/process" => events_of(Some(Category::PROCESS)),
        "/events/file" => events_of(Some(Category::FILE)),
        "/events/network" => events_of(Some(Category::NETWORK)),
        "/events/security" => events_of(Some(Category::SECURITY)),
        "/stats" => Ok(Answer::ok(&trace()?.stats())),
        "/types" => trace().map(|_| event_types()),
        "/policies" => Ok(Answer::ok(&enforcer()?.policies())),
        "/enforcement-log" => {
            let limit = call.query.limit(LOG_ROWS);
            Ok(Answer::ok(&enforcer()?.recent_log(limit)))
        }
        _ => match route.strip_prefix("/policies/") {
            Some(id) => policy(enforcer()?, id),
            None => Err(not_found()),
        },
    }
}

/// Oldest first, the newest ones when there are more than the limit.
fn events<T: Tracer>(trace: &T, query: Query<'_>, category: Option<Category>) -> Answer {
    let min_severity = Severity::from_name(&query.get("min_severity")).unwrap_or(Severity::Info);
    let page = trace.recent(&RecentQuery {
        after: None,
        limit: query.limit(EVENTS),
        category,
        min_severity,
    });
    Answer::ok(&borrowed(&page.records))
}

fn event_types() -> Answer {
    let kinds: Vec<KindInfo> = EVENT_KINDS
        .iter()
        .map(|kind| KindInfo {
            id: kind.id,
            name: kind.name,
            category: kind.category.to_string(),
            description: kind.description,
        })
        .collect();
    Answer::ok(&kinds)
}

fn policy(enforcer: &Enforcer, id: &str) -> Result<Answer, Answer> {
    // An id past `u32` must not wrap onto another policy.
    let id = id
        .parse::<u32>()
        .ok()
        .filter(|&id| id > 0)
        .ok_or_else(|| Answer::error(StatusCode::BAD_REQUEST, "invalid policy id"))?;
    let policies = enforcer.policies();
    let found = policies.iter().find(|policy| policy.id == id);
    let found = found
        .ok_or_else(|| Answer::error(StatusCode::NOT_FOUND, format!("policy {id} not found")))?;
    Ok(Answer::ok(found))
}

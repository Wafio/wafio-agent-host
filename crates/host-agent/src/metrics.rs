//! The optional OpenMetrics listener.

#[cfg(test)]
mod tests;

use std::{
    convert::Infallible,
    fs,
    net::IpAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Context as _, Result, anyhow};
use bytes::Bytes;
use http_body_util::Full;
use hyper::{
    Method, Request, Response, StatusCode, body::Incoming, header, server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::{net::TcpListener, sync::Semaphore};
use tokio_util::sync::CancellationToken;
use wafio_host_brand::env_key;
use wafio_host_control::{DeliveryStats, Link};

const CONTENT_TYPE: &str = "application/openmetrics-text; version=1.0.0; charset=utf-8";
const HEADER_TIMEOUT: Duration = Duration::from_secs(5);
/// For one whole connection, which takes one request.
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(10);
/// A scraper needs one; any local process may connect.
const MAX_CONNECTIONS: usize = 16;
const ACCEPT_RETRY: Duration = Duration::from_secs(1);

/// The reasons are Go's, which operators may have searched for.
pub(crate) fn check_address(address: &str) -> Result<()> {
    let refused = |reason: String| {
        anyhow!(
            "{}: address {address:?}: {reason}",
            env_key!("METRICS_ADDR")
        )
    };
    let host = host_of(address).map_err(|why| refused(format!("address {address}: {why}")))?;
    let loopback = host
        .parse::<IpAddr>()
        .is_ok_and(|ip| ip.to_canonical().is_loopback());
    if !loopback {
        return Err(refused(
            "must bind a loopback IP literal (127.0.0.1 or [::1])".into(),
        ));
    }
    Ok(())
}

fn host_of(address: &str) -> Result<&str, &'static str> {
    const NO_PORT: &str = "missing port in address";
    const COLONS: &str = "too many colons in address";
    let colon = address.rfind(':').ok_or(NO_PORT)?;
    let host = match address.strip_prefix('[') {
        Some(bracketed) => {
            let end = bracketed.find(']').ok_or("missing ']' in address")? + 1;
            match &address[end + 1..] {
                "" => return Err(NO_PORT),
                _ if end + 1 == colon => &address[1..end],
                rest if rest.starts_with(':') => return Err(COLONS),
                _ => return Err(NO_PORT),
            }
        }
        None if address[..colon].contains(':') => return Err(COLONS),
        None => &address[..colon],
    };
    if host.contains('[') {
        return Err("unexpected '[' in address");
    }
    if host.contains(']') {
        return Err("unexpected ']' in address");
    }
    Ok(host)
}

#[cfg_attr(not(test), expect(dead_code, reason = "the run does not call it yet"))]
pub(crate) async fn listen(address: &str) -> Result<TcpListener> {
    check_address(address)?;
    TcpListener::bind(address)
        .await
        .with_context(|| format!("{}: listen", env_key!("METRICS_ADDR")))
}

/// Answers scrapes until `stop` is cancelled. `started` is what the uptime counts from.
#[cfg_attr(not(test), expect(dead_code, reason = "the run does not call it yet"))]
pub(crate) async fn serve(
    listener: TcpListener,
    link: Link,
    started: Instant,
    stop: CancellationToken,
) {
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    while let Some(accepted) = stop.run_until_cancelled(listener.accept()).await {
        let socket = match accepted {
            Ok((socket, _)) => socket,
            Err(error) => {
                tracing::warn!("metrics server: {error}");
                tokio::time::sleep(ACCEPT_RETRY).await;
                continue;
            }
        };
        let Ok(slot) = slots.clone().try_acquire_owned() else {
            continue;
        };
        let link = link.clone();
        tokio::spawn(async move {
            let service = service_fn(move |request: Request<Incoming>| {
                let scrape = || render(started.elapsed(), &link.delivery(), link.send_failures());
                let response = answer(request.method(), request.uri().path(), scrape);
                async move { Ok::<_, Infallible>(response) }
            });
            let connection = http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(HEADER_TIMEOUT)
                .keep_alive(false)
                .serve_connection(TokioIo::new(socket), service);
            // A scraper that gives up is not worth a line.
            let _ = tokio::time::timeout(CONNECTION_TIMEOUT, connection).await;
            drop(slot);
        });
    }
}

fn answer(method: &Method, path: &str, scrape: impl FnOnce() -> String) -> Response<Full<Bytes>> {
    let (status, content_type, body) = if path != "/metrics" {
        let text = "404 page not found\n".into();
        (StatusCode::NOT_FOUND, "text/plain; charset=utf-8", text)
    } else if method != Method::GET && method != Method::HEAD {
        let text = "method not allowed\n".into();
        (
            StatusCode::METHOD_NOT_ALLOWED,
            "text/plain; charset=utf-8",
            text,
        )
    } else {
        (StatusCode::OK, CONTENT_TYPE, scrape())
    };
    let mut response = Response::new(Full::new(Bytes::from(body)));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static(content_type),
    );
    let extra = match status {
        StatusCode::METHOD_NOT_ALLOWED => Some((header::ALLOW, "GET, HEAD")),
        StatusCode::OK => Some((header::CACHE_CONTROL, "no-store")),
        _ => None,
    };
    if let Some((name, value)) = extra {
        headers.insert(name, header::HeaderValue::from_static(value));
    }
    response
}

/// The families in name order, as the Go agent wrote them.
fn render(uptime: Duration, delivery: &DeliveryStats, send_failures: u64) -> String {
    let threads = fs::read_dir("/proc/self/task").map_or(0, Iterator::count);
    format!(
        "# TYPE wafio_agent_goroutines gauge\n\
         # HELP wafio_agent_goroutines Goroutines in the agent process.\n\
         wafio_agent_goroutines {threads}\n\
         # TYPE wafio_agent_uptime_seconds gauge\n\
         # HELP wafio_agent_uptime_seconds Seconds since the agent process started.\n\
         wafio_agent_uptime_seconds {uptime}\n\
         # TYPE wafio_host_telemetry_dropped counter\n\
         # HELP wafio_host_telemetry_dropped Host telemetry discarded before acknowledgement \
         (expired or retention full).\n\
         wafio_host_telemetry_dropped_total{{unit=\"batches\"}} {dropped_batches}\n\
         wafio_host_telemetry_dropped_total{{unit=\"events\"}} {dropped_events}\n\
         # TYPE wafio_host_telemetry_pending gauge\n\
         # HELP wafio_host_telemetry_pending Host telemetry retained until the control plane \
         acknowledges it.\n\
         wafio_host_telemetry_pending{{unit=\"batches\"}} {pending_batches}\n\
         wafio_host_telemetry_pending{{unit=\"bytes\"}} {pending_bytes}\n\
         # TYPE wafio_host_telemetry_send_failures counter\n\
         # HELP wafio_host_telemetry_send_failures Host telemetry batches that could not be \
         marshalled or sent.\n\
         wafio_host_telemetry_send_failures_total {send_failures}\n\
         # EOF\n",
        uptime = uptime.as_secs_f64(),
        dropped_batches = delivery.dropped_batches,
        dropped_events = delivery.dropped_events,
        pending_batches = delivery.pending_batches,
        pending_bytes = delivery.pending_bytes,
    )
}

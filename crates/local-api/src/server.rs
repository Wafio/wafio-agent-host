//! Accepts connections, with a cap on their number and on the time a request may take.

use std::{convert::Infallible, io, net::SocketAddr, sync::Arc, time::Duration};

use hyper::{
    Method, Request, Response, StatusCode,
    body::Incoming,
    header::{AUTHORIZATION, CONTENT_TYPE, HeaderValue, SERVER, WWW_AUTHENTICATE},
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use rustix::io::Errno;
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{OwnedSemaphorePermit, Semaphore},
};
use tokio_util::sync::CancellationToken;
use wafio_host_enforce::Enforcer;
use wafio_host_firewall::Firewall;
use wafio_host_trace::TraceRuntime;

use crate::{
    LocalToken, ServeError,
    request::{self, Query},
    response::{Answer, Body},
    router::{self, Api, Call, MAX_STREAMS},
    sources::{HostFirewall, Tracer},
    sse,
    write_deadline::WriteDeadline,
};

/// Open connections, the event streams among them.
pub(crate) const MAX_CONNECTIONS: usize = 64;
/// For the headers of a request, and for an idle connection between two.
const HEADER_TIMEOUT: Duration = Duration::from_secs(30);
/// For a client that takes no bytes of its answer.
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_HEADERS: usize = 64;
const MAX_HEADER_BYTES: usize = 16 * 1024;
/// For the requests that are being answered when the server stops.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
const ACCEPT_PAUSE: Duration = Duration::from_secs(1);
/// Of a path in a log line.
const LOGGED_PATH: usize = 200;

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
    let api = Api {
        token,
        firewall: services.firewall,
        trace: services.trace,
        enforcer: services.enforcer,
        streams: Arc::new(Semaphore::new(MAX_STREAMS)),
        stop,
    };
    run(listener, Arc::new(api)).await
}

pub(crate) async fn run<F: HostFirewall, T: Tracer>(
    listener: TcpListener,
    api: Arc<Api<F, T>>,
) -> Result<(), ServeError> {
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let stop = api.stop.clone();
    while let Some(accepted) = stop.run_until_cancelled(accept(&listener, &slots)).await {
        let (socket, peer, slot) = accepted?;
        tokio::spawn(connection(Arc::clone(&api), socket, peer, slot));
    }
    let all = u32::try_from(MAX_CONNECTIONS).unwrap_or(u32::MAX);
    let _ = tokio::time::timeout(DRAIN_TIMEOUT, slots.acquire_many(all)).await;
    Ok(())
}

/// Waits for a free slot, then for a connection. Past the cap, clients wait in the backlog of the listener.
async fn accept(
    listener: &TcpListener,
    slots: &Arc<Semaphore>,
) -> io::Result<(TcpStream, SocketAddr, OwnedSemaphorePermit)> {
    let slot = Arc::clone(slots).acquire_owned().await;
    let slot = slot.map_err(io::Error::other)?;
    loop {
        match listener.accept().await {
            Ok((socket, peer)) => return Ok((socket, peer, slot)),
            Err(error) if passes(&error) => {
                tracing::warn!("local API: accept: {error}");
                tokio::time::sleep(ACCEPT_PAUSE).await;
            }
            Err(error) => return Err(error),
        }
    }
}

/// An accept failure that the next call may not meet.
fn passes(error: &io::Error) -> bool {
    let full = [Errno::MFILE, Errno::NFILE, Errno::NOBUFS, Errno::NOMEM];
    Errno::from_io_error(error).is_some_and(|errno| full.contains(&errno))
        || matches!(
            error.kind(),
            io::ErrorKind::ConnectionAborted
                | io::ErrorKind::ConnectionReset
                | io::ErrorKind::Interrupted
        )
}

async fn connection<F: HostFirewall, T: Tracer>(
    api: Arc<Api<F, T>>,
    socket: TcpStream,
    peer: SocketAddr,
    _slot: OwnedSemaphorePermit,
) {
    let stop = api.stop.clone();
    let service = service_fn(move |request| {
        let api = Arc::clone(&api);
        async move { Ok::<_, Infallible>(handle(api, peer, request).await) }
    });
    let socket = TokioIo::new(WriteDeadline::new(socket, WRITE_TIMEOUT));
    let connection = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_TIMEOUT)
        .max_headers(MAX_HEADERS)
        .max_buf_size(MAX_HEADER_BYTES)
        .serve_connection(socket, service);
    tokio::pin!(connection);
    let served = tokio::select! {
        served = connection.as_mut() => served,
        () = stop.cancelled() => {
            connection.as_mut().graceful_shutdown();
            connection.await
        }
    };
    if let Err(error) = served {
        tracing::debug!("local API: connection from {peer}: {error}");
    }
}

/// The token is checked before anything else of a request is read, and one refusal answers every path.
async fn handle<F: HostFirewall, T: Tracer>(
    api: Arc<Api<F, T>>,
    peer: SocketAddr,
    request: Request<Incoming>,
) -> Response<Body> {
    let (head, body) = request.into_parts();
    let path = head.uri.path();
    if path == "/healthz" {
        return health();
    }
    let changes = path.starts_with("/api/")
        && !matches!(head.method, Method::GET | Method::HEAD | Method::OPTIONS);
    let authorization = head.headers.get(AUTHORIZATION);
    if !api
        .token
        .authorizes(authorization.map(HeaderValue::as_bytes))
    {
        if changes {
            let (method, path) = (&head.method, logged(path));
            tracing::warn!(
                "local API: refused {method} {path:?} from {peer}: missing or invalid token"
            );
        }
        return unauthorized();
    }
    let response = if path == "/api/ebpf/stream" {
        let query = Query(head.uri.query().unwrap_or_default());
        sse::respond(api, &head.method, query)
    } else {
        routed(api, head.method.clone(), head.uri.clone(), body).await
    };
    if changes {
        let (method, path, status) = (&head.method, logged(path), response.status().as_u16());
        tracing::info!("local API: {method} {path:?} from {peer} -> {status}");
    }
    response
}

/// Any local process chooses the path, so a log line takes only its start.
fn logged(path: &str) -> &str {
    &path[..path.floor_char_boundary(LOGGED_PATH)]
}

async fn routed<F: HostFirewall, T: Tracer>(
    api: Arc<Api<F, T>>,
    method: Method,
    target: hyper::Uri,
    body: Incoming,
) -> Response<Body> {
    let body = match request::body(body).await {
        Ok(body) => body,
        Err(refused) => return refused.into_response(),
    };
    // The handlers take the dataplane lock and walk maps.
    let answer = tokio::task::spawn_blocking(move || {
        let call = Call {
            method: &method,
            path: target.path(),
            query: Query(target.query().unwrap_or_default()),
            body: &body,
        };
        router::route(&api, &call)
    });
    let answer = answer.await.unwrap_or_else(|error| {
        tracing::error!("local API: a handler failed: {error}");
        Answer::error(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
    });
    answer.into_response()
}

/// Open to all, and with no name of the server.
fn health() -> Response<Body> {
    let mut response = Answer::untyped(StatusCode::OK, r#"{"ok":true}"#).into_response();
    let headers = response.headers_mut();
    headers.remove(SERVER);
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    response
}

fn unauthorized() -> Response<Body> {
    let mut response = Answer::error(StatusCode::UNAUTHORIZED, "unauthorized").into_response();
    let challenge = HeaderValue::from_static(r#"Bearer realm="wafio-host-agent""#);
    response.headers_mut().insert(WWW_AUTHENTICATE, challenge);
    response
}

//! Accepts connections and answers their requests, with a cap on the time a request may take.

use std::{convert::Infallible, io, net::SocketAddr, sync::Arc, time::Duration};

use hyper::{
    Method, Request, Response, StatusCode,
    body::Incoming,
    header::{AUTHORIZATION, CONNECTION, CONTENT_TYPE, HeaderValue, SERVER, WWW_AUTHENTICATE},
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use rustix::io::Errno;
use tokio::{
    net::{TcpListener, TcpStream},
    sync::Semaphore,
};
use tokio_util::sync::CancellationToken;
use wafio_host_enforce::Enforcer;
use wafio_host_firewall::Firewall;
use wafio_host_model::firewall::IpEntry;
use wafio_host_trace::TraceRuntime;

use crate::{
    LocalToken, ServeError,
    connections::{Connections, MAX_CONNECTIONS, Trust},
    firewall_changes, jail_push,
    refusals::Refusals,
    request::{self, MAX_BODY, Query},
    response::{Answer, Body},
    router::{self, Api, Call, MAX_STREAMS},
    sources::{HostFirewall, Tracer},
    sse,
    write_deadline::WriteDeadline,
};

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
/// The one path the jail token opens.
const BLOCKLIST: &str = "/api/ebpf/blocklist";

/// The parts that run. The routes of a missing one answer 503.
#[derive(Clone, Default)]
pub struct Services {
    pub firewall: Option<Firewall>,
    pub trace: Option<TraceRuntime>,
    pub enforcer: Option<Enforcer>,
    /// Opens the jail push and nothing else.
    pub jail_token: Option<LocalToken>,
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
        jail_token: services.jail_token,
        refusals: Refusals::default(),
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
    let mut connections = Connections::new(MAX_CONNECTIONS);
    let stop = api.stop.clone();
    while let Some(accepted) = stop.run_until_cancelled(accept(&listener)).await {
        let (socket, peer) = accepted?;
        let api = Arc::clone(&api);
        connections.open(move |trust| connection(api, socket, peer, trust));
    }
    connections.drain(DRAIN_TIMEOUT).await;
    Ok(())
}

async fn accept(listener: &TcpListener) -> io::Result<(TcpStream, SocketAddr)> {
    loop {
        match listener.accept().await {
            Ok(accepted) => return Ok(accepted),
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
    trust: Trust,
) {
    let stop = api.stop.clone();
    let service = service_fn(move |request| {
        let (api, trust) = (Arc::clone(&api), trust.clone());
        async move { Ok::<_, Infallible>(handle(api, peer, &trust, request).await) }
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
    trust: &Trust,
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
    let authorization = authorization.map(HeaderValue::as_bytes);
    let response = if api.token.authorizes(authorization) {
        trust.grant();
        if path == "/api/ebpf/stream" {
            let query = Query(head.uri.query().unwrap_or_default());
            sse::respond(api, &head.method, query)
        } else {
            routed(api, head.method.clone(), head.uri.clone(), body).await
        }
    } else {
        let pushes = head.method == Method::POST
            && path == BLOCKLIST
            && (api.jail_token.as_ref()).is_some_and(|token| token.authorizes(authorization));
        let entry = if pushes {
            jail_push::entry(body).await
        } else {
            None
        };
        let Some(entry) = entry else {
            if changes {
                api.refusals.note(&head.method, logged(path), peer);
            }
            return unauthorized();
        };
        jailed(api, entry).await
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
    let body = match request::body(body, MAX_BODY).await {
        Ok(body) => body,
        Err(refused) => return refused.into_response(),
    };
    blocking(move || {
        let call = Call {
            method: &method,
            path: target.path(),
            query: Query(target.query().unwrap_or_default()),
            body: &body,
        };
        router::route(&api, &call)
    })
    .await
}

async fn jailed<F: HostFirewall, T: Tracer>(api: Arc<Api<F, T>>, entry: IpEntry) -> Response<Body> {
    blocking(move || {
        let answer = firewall_changes::block(api.firewall.as_ref(), vec![entry], true);
        answer.unwrap_or_else(|refused| refused)
    })
    .await
}

/// The handlers take the dataplane lock and walk maps.
async fn blocking(handler: impl FnOnce() -> Answer + Send + 'static) -> Response<Body> {
    let answer = tokio::task::spawn_blocking(handler).await;
    let answer = answer.unwrap_or_else(|error| {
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
    let headers = response.headers_mut();
    headers.insert(WWW_AUTHENTICATE, challenge);
    // A client without the token does not keep a connection.
    headers.insert(CONNECTION, HeaderValue::from_static("close"));
    response
}

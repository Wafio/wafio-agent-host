//! A local server that answers by path and query, and the replies it gives.

use std::{
    collections::BTreeMap,
    convert::Infallible,
    net::SocketAddr,
    sync::{Arc, Mutex},
};

use bytes::Bytes;
use http_body_util::Full;
use hyper::{Response, service::service_fn};
use hyper_util::rt::TokioIo;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpListener,
};
use tokio_rustls::TlsAcceptor;

#[derive(Clone, Default)]
pub(super) struct Reply {
    status: u16,
    location: Option<String>,
    body: Vec<u8>,
}

pub(super) fn ok(body: impl Into<Vec<u8>>) -> Reply {
    Reply {
        status: 200,
        body: body.into(),
        location: None,
    }
}

pub(super) fn status(status: u16) -> Reply {
    Reply {
        status,
        ..Reply::default()
    }
}

pub(super) fn moved(to: impl Into<String>) -> Reply {
    Reply {
        status: 302,
        location: Some(to.into()),
        body: Vec::new(),
    }
}

/// A server that answers by path and query, 404 for the rest, and notes what it was asked.
pub(super) struct Server {
    pub address: SocketAddr,
    pub requests: Arc<Mutex<Vec<(String, String)>>>,
}

impl Server {
    pub async fn start(replies: impl IntoIterator<Item = (String, Reply)>) -> Self {
        Self::start_with(replies, None).await
    }

    pub async fn start_with(
        replies: impl IntoIterator<Item = (String, Reply)>,
        tls: Option<TlsAcceptor>,
    ) -> Self {
        let replies: Arc<BTreeMap<_, _>> = Arc::new(replies.into_iter().collect());
        let requests = Arc::new(Mutex::new(Vec::new()));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let seen = requests.clone();
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let (replies, seen, tls) = (replies.clone(), seen.clone(), tls.clone());
                tokio::spawn(async move {
                    match tls {
                        Some(tls) => {
                            if let Ok(stream) = tls.accept(stream).await {
                                serve(stream, replies, seen).await;
                            }
                        }
                        None => serve(stream, replies, seen).await,
                    }
                });
            }
        });
        Self { address, requests }
    }

    pub fn url(&self) -> String {
        format!("http://{}", self.address)
    }

    pub fn requests(&self) -> Vec<String> {
        let requests = self.requests.lock().unwrap();
        requests.iter().map(|(line, _)| line.clone()).collect()
    }
}

async fn serve<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    replies: Arc<BTreeMap<String, Reply>>,
    seen: Arc<Mutex<Vec<(String, String)>>>,
) {
    let service = service_fn(move |request: hyper::Request<hyper::body::Incoming>| {
        let path = request
            .uri()
            .path_and_query()
            .map_or("", |path| path.as_str());
        let agent = request
            .headers()
            .get("user-agent")
            .and_then(|v| v.to_str().ok());
        seen.lock().unwrap().push((
            format!("{} {path}", request.method()),
            agent.unwrap_or_default().to_owned(),
        ));
        let reply = replies.get(path).cloned().unwrap_or_else(|| status(404));
        let mut response = Response::builder().status(reply.status);
        if let Some(location) = reply.location {
            response = response.header("location", location);
        }
        let response = response.body(Full::new(Bytes::from(reply.body))).unwrap();
        std::future::ready(Ok::<_, Infallible>(response))
    });
    // A client that hangs up early is part of some tests.
    let _ = hyper::server::conn::http1::Builder::new()
        .serve_connection(TokioIo::new(stream), service)
        .await;
}

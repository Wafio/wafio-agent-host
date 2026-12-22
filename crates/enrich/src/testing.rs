//! A container runtime and an API server for tests, and helpers for a cgroup tree.

use std::{
    collections::HashMap,
    fs,
    os::unix::fs::MetadataExt,
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};

use rustls::{ServerConfig, pki_types::PrivateKeyDer};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, UnixListener},
    sync::mpsc::UnboundedReceiver,
    task::{JoinHandle, JoinSet},
};
use tokio_rustls::TlsAcceptor;

use crate::KubernetesApi;

pub(crate) const ID_A: &str = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";
pub(crate) const ID_B: &str = "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2";

pub(crate) fn mkdirs<S: AsRef<str>>(root: &Path, dirs: &[S]) {
    for dir in dirs {
        fs::create_dir_all(root.join(dir.as_ref().trim_start_matches('/'))).unwrap();
    }
}

pub(crate) fn inode(root: &Path, dir: &str) -> u64 {
    fs::symlink_metadata(root.join(dir.trim_start_matches('/')))
        .unwrap()
        .ino()
}

/// Waits for something a background task does.
pub(crate) async fn until(what: &str, mut done: impl FnMut() -> bool) {
    // Longer than any timeout the code under test waits for, also on a paused clock.
    for _ in 0..6000 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("never happened: {what}");
}

pub(crate) enum Reply {
    Answer(u16, String),
    /// A body that ends when the sender is dropped.
    Stream(UnboundedReceiver<String>),
    /// Takes the request and says nothing.
    Hang,
}

pub(crate) type Routes = Arc<dyn Fn(&str) -> Reply + Send + Sync>;

#[derive(Clone, Deserialize)]
pub(crate) struct Fixed {
    pub(crate) status: u16,
    pub(crate) body: String,
}

/// Serves a fixed status and body per path; other paths are 404.
pub(crate) fn fixed(responses: HashMap<String, Fixed>) -> Routes {
    Arc::new(move |path| match responses.get(path) {
        Some(fixed) => Reply::Answer(fixed.status, fixed.body.clone()),
        None => Reply::Answer(404, String::new()),
    })
}

/// A container in the words of the golden files. The labels themselves are not kept: only the pod and its namespace
/// are read from them.
pub(crate) fn view(id: &str, info: [&str; 2], privileged: bool, pod: [&str; 2]) -> Value {
    json!({
        "id": id, "name": info[0], "image": info[1], "privileged": privileged,
        "k8s_pod": pod[0], "k8s_namespace": pod[1],
    })
}

pub(crate) fn without_labels(mut expected: Value) -> Value {
    if let Some(container) = expected.as_object_mut() {
        container.remove("labels");
    }
    expected
}

/// Dropping it closes the listener and every connection.
pub(crate) struct Server {
    /// The head of each request.
    requests: Arc<Mutex<Vec<String>>>,
    accept: JoinHandle<()>,
}

impl Server {
    pub(crate) fn requests(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.accept.abort();
    }
}

async fn answer(
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    routes: Routes,
    requests: Arc<Mutex<Vec<String>>>,
) {
    let mut head = Vec::new();
    let mut buffer = [0; 1024];
    while !head.windows(4).any(|window| window == b"\r\n\r\n") {
        match stream.read(&mut buffer).await {
            Ok(0) | Err(_) => return,
            Ok(read) => head.extend_from_slice(&buffer[..read]),
        }
    }
    let head = String::from_utf8(head).unwrap();
    let target = head.split(' ').nth(1).unwrap();
    let reply = routes(target.split('?').next().unwrap());
    requests.lock().unwrap().push(head);
    // A client that stops reading closes the connection, which fails these writes.
    match reply {
        Reply::Answer(status, body) => {
            let length = body.len();
            let answer = format!(
                "HTTP/1.1 {status} X\r\ncontent-length: {length}\r\nconnection: close\r\n\r\n{body}"
            );
            let _ = stream.write_all(answer.as_bytes()).await;
        }
        Reply::Stream(mut pieces) => {
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nconnection: close\r\n\r\n")
                .await;
            while let Some(piece) = pieces.recv().await {
                let _ = stream.write_all(piece.as_bytes()).await;
                let _ = stream.flush().await;
            }
        }
        Reply::Hang => std::future::pending().await,
    }
    let _ = stream.shutdown().await;
}

pub(crate) fn unix_server(socket: &Path, routes: Routes) -> Server {
    let _ = fs::remove_file(socket);
    let listener = UnixListener::bind(socket).unwrap();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let seen = requests.clone();
    let accept = tokio::spawn(async move {
        let mut connections = JoinSet::new();
        while let Ok((stream, _)) = listener.accept().await {
            connections.spawn(answer(stream, routes.clone(), seen.clone()));
        }
    });
    Server { requests, accept }
}

/// An API server on the loopback address, with the service account files that trust it in `dir`.
pub(crate) async fn tls_server(dir: &Path, routes: Routes) -> (Server, KubernetesApi) {
    let key = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned()]).unwrap();
    #[expect(deprecated, reason = "the other provider is not built")]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![key.cert.der().clone()],
            PrivateKeyDer::Pkcs8(key.signing_key.serialize_der().into()),
        )
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = KubernetesApi {
        host: "127.0.0.1".into(),
        port: listener.local_addr().unwrap().port().to_string(),
        token: dir.join("token"),
        ca: dir.join("ca.crt"),
    };
    fs::write(&api.token, "test-token\n").unwrap();
    fs::write(&api.ca, key.cert.pem()).unwrap();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let seen = requests.clone();
    let accept = tokio::spawn(async move {
        let mut connections = JoinSet::new();
        while let Ok((stream, _)) = listener.accept().await {
            let (acceptor, routes, seen) = (acceptor.clone(), routes.clone(), seen.clone());
            connections.spawn(async move {
                if let Ok(stream) = acceptor.accept(stream).await {
                    answer(stream, routes, seen).await;
                }
            });
        }
    });
    (Server { requests, accept }, api)
}

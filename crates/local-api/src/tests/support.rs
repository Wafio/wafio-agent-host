//! A server on a free loopback port and the small HTTP client that talks to it.

use std::{
    cell::RefCell,
    collections::BTreeMap,
    io,
    net::SocketAddr,
    sync::{Arc, Once},
    time::Duration,
};

use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    task::JoinHandle,
};
use tokio_util::sync::CancellationToken;
use wafio_host_enforce::Enforcer;

use crate::{
    LocalToken, ServeError,
    router::{Api, MAX_STREAMS},
    server,
    sources::{HostFirewall, Tracer},
};

pub(crate) const TOKEN: &str = "golden-token";
pub(crate) const BEARER: &str = "Bearer golden-token";
/// Longer than any answer of a test takes.
const PATIENCE: Duration = Duration::from_secs(10);

pub(crate) fn api<F, T>(
    firewall: Option<F>,
    trace: Option<T>,
    enforcer: Option<Enforcer>,
) -> Api<F, T> {
    Api {
        token: LocalToken::fixed(TOKEN),
        jail_token: None,
        refusals: Default::default(),
        firewall,
        trace,
        enforcer,
        streams: Arc::new(Semaphore::new(MAX_STREAMS)),
        stop: CancellationToken::new(),
    }
}

pub(crate) struct Server {
    pub addr: SocketAddr,
    stop: CancellationToken,
    task: Option<JoinHandle<Result<(), ServeError>>>,
}

impl Server {
    pub async fn start<F: HostFirewall, T: Tracer>(api: Api<F, T>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("a port");
        let addr = listener.local_addr().expect("an address");
        let stop = api.stop.clone();
        let task = tokio::spawn(server::run(listener, Arc::new(api)));
        Self {
            addr,
            stop,
            task: Some(task),
        }
    }

    pub async fn call(
        &self,
        method: &str,
        path: &str,
        authorization: Option<&str>,
        body: Option<&str>,
    ) -> Reply {
        call(self.addr, method, path, authorization, body).await
    }

    pub async fn get(&self, path: &str) -> Reply {
        self.call("GET", path, Some(BEARER), None).await
    }

    pub async fn send(&self, method: &str, path: &str, body: &str) -> Reply {
        self.call(method, path, Some(BEARER), Some(body)).await
    }

    /// Stops the server and waits for it to end.
    pub async fn stop(mut self) -> Result<(), ServeError> {
        self.stop.cancel();
        let task = self.task.take().expect("a running server");
        let ended = tokio::time::timeout(PATIENCE, task).await;
        ended
            .expect("the server ends")
            .expect("the server does not panic")
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

#[derive(Debug)]
pub(crate) struct Reply {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

impl Reply {
    pub fn text(&self) -> &str {
        std::str::from_utf8(&self.body).expect("a text body")
    }

    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.body).expect("a JSON body")
    }

    /// As the golden files write an answer.
    pub fn golden(&self) -> Value {
        let mut headers = self.headers.clone();
        for varying in ["date", "content-length", "transfer-encoding"] {
            headers.remove(varying);
        }
        // Added to every refusal after the golden files were recorded.
        if self.status == 401 {
            assert_eq!(headers.remove("connection").as_deref(), Some("close"));
        }
        let json = headers.get("content-type").map(String::as_str) == Some("application/json");
        let body = json
            .then(|| serde_json::from_slice(&self.body).ok())
            .flatten()
            .unwrap_or_else(|| Value::from(String::from_utf8_lossy(&self.body).into_owned()));
        json!({ "status": self.status, "headers": headers, "body": body })
    }
}

/// The status line and the headers, and whatever of the body came with them.
pub(crate) async fn head(socket: &mut TcpStream) -> io::Result<(Reply, Vec<u8>)> {
    let mut seen = Vec::new();
    let end = loop {
        if let Some(end) = seen.windows(4).position(|window| window == b"\r\n\r\n") {
            break end;
        }
        if socket.read_buf(&mut seen).await? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
    };
    let rest = seen.split_off(end + 4);
    let head = String::from_utf8_lossy(&seen);
    let mut lines = head.split("\r\n").filter(|line| !line.is_empty());
    let status = lines.next().and_then(|line| line.split(' ').nth(1));
    let status = status
        .and_then(|status| status.parse().ok())
        .expect("a status");
    let headers = lines
        .filter_map(|line| line.split_once(": "))
        .map(|(name, value)| (name.to_ascii_lowercase(), value.to_owned()))
        .collect();
    let reply = Reply {
        status,
        headers,
        body: Vec::new(),
    };
    Ok((reply, rest))
}

/// Writes `request` as it is and reads one whole answer.
pub(crate) async fn exchange(socket: &mut TcpStream, request: &[u8]) -> io::Result<Reply> {
    // A refusal can come before the whole request is taken.
    let written = socket.write_all(request).await;
    let (mut reply, mut body) = match head(socket).await {
        Ok(answer) => answer,
        Err(error) => return Err(written.err().unwrap_or(error)),
    };
    // The answer to HEAD states a length and carries nothing.
    let length = reply.headers.get("content-length");
    let length = length.filter(|_| !request.starts_with(b"HEAD "));
    let length: usize = length.map_or(0, |length| length.parse().expect("a length"));
    while body.len() < length {
        if socket.read_buf(&mut body).await? == 0 {
            break;
        }
    }
    reply.body = body;
    Ok(reply)
}

pub(crate) fn request(
    method: &str,
    path: &str,
    authorization: Option<&str>,
    body: Option<&str>,
) -> String {
    let mut request = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\n");
    if let Some(authorization) = authorization {
        request.push_str(&format!("Authorization: {authorization}\r\n"));
    }
    let body = body.unwrap_or_default();
    if !body.is_empty() {
        request.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    request.push_str("\r\n");
    request.push_str(body);
    request
}

pub(crate) async fn call(
    addr: SocketAddr,
    method: &str,
    path: &str,
    authorization: Option<&str>,
    body: Option<&str>,
) -> Reply {
    let mut socket = TcpStream::connect(addr).await.expect("a connection");
    let request = request(method, path, authorization, body);
    let answer = exchange(&mut socket, request.as_bytes());
    let answer = tokio::time::timeout(PATIENCE, answer).await;
    answer.expect("an answer in time").expect("an answer")
}

/// An open event stream.
pub(crate) struct Events {
    pub head: Reply,
    socket: TcpStream,
    /// Bytes off the wire, still in chunks.
    raw: Vec<u8>,
    text: String,
}

impl Events {
    pub async fn open(addr: SocketAddr, query: &str) -> Self {
        let mut socket = TcpStream::connect(addr).await.expect("a connection");
        let path = format!("/api/ebpf/stream{query}");
        let request = request("GET", &path, Some(BEARER), None);
        socket
            .write_all(request.as_bytes())
            .await
            .expect("a request");
        let (head, raw) = head(&mut socket).await.expect("an answer");
        Self {
            head,
            socket,
            raw,
            text: String::new(),
        }
    }

    /// The next frame or heartbeat, with its blank line; `None` when the stream ends.
    pub async fn frame(&mut self) -> Option<String> {
        loop {
            if let Some(end) = self.text.find("\n\n") {
                let rest = self.text.split_off(end + 2);
                return Some(std::mem::replace(&mut self.text, rest));
            }
            if self.unchunk() {
                continue;
            }
            let read = tokio::time::timeout(PATIENCE, self.socket.read_buf(&mut self.raw)).await;
            if read.expect("a frame in time").unwrap_or(0) == 0 {
                return None;
            }
        }
    }

    /// Moves one whole chunk into the text.
    fn unchunk(&mut self) -> bool {
        let Some(line) = self.raw.windows(2).position(|window| window == b"\r\n") else {
            return false;
        };
        let size = std::str::from_utf8(&self.raw[..line]).expect("a chunk size");
        let size = usize::from_str_radix(size, 16).expect("a chunk size");
        let end = line + 2 + size + 2;
        if size == 0 || self.raw.len() < end {
            return false;
        }
        let chunk = std::str::from_utf8(&self.raw[line + 2..line + 2 + size]).expect("UTF-8");
        self.text.push_str(chunk);
        self.raw.drain(..end);
        true
    }
}

/// The frames of a batch, parsed so that they can be compared with golden text.
pub(crate) fn parse_frame(frame: &str) -> Value {
    if let Some(comment) = frame.strip_prefix(": ") {
        return json!({ "comment": comment.trim_end() });
    }
    let mut lines = frame.lines();
    let mut field = |name: &str| {
        let line = lines.next().expect("a line");
        line.strip_prefix(name).expect("a field").to_owned()
    };
    let (event, id, data) = (field("event: "), field("id: "), field("data: "));
    let data: Value = serde_json::from_str(&data).expect("JSON data");
    json!({ "event": event, "id": id, "data": data })
}

thread_local! {
    static LOGGED: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

struct ThreadLog;

impl io::Write for ThreadLog {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        LOGGED.with_borrow_mut(|logged| logged.extend_from_slice(bytes));
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// What this thread logs, which in a test runtime is every task.
pub(crate) struct Log;

impl Log {
    /// One subscriber for the whole run: one per thread loses lines when tests run side by side.
    pub fn capture() -> Self {
        static INSTALL: Once = Once::new();
        INSTALL.call_once(|| {
            let subscriber = tracing_subscriber::fmt().with_writer(|| ThreadLog).finish();
            tracing::subscriber::set_global_default(subscriber).expect("no other subscriber");
        });
        LOGGED.with_borrow_mut(Vec::clear);
        Self
    }

    /// The lines that contain `part`.
    pub fn lines(&self, part: &str) -> Vec<String> {
        let text = LOGGED.with_borrow(|logged| String::from_utf8_lossy(logged).into_owned());
        let lines = text.lines().filter(|line| line.contains(part));
        lines.map(str::to_owned).collect()
    }
}

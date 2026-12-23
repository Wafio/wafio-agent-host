//! What a local process cannot make the API hold or wait for.

use std::{io, time::Duration};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

use super::{
    fakes::{FakeFirewall, FakeTrace},
    support::{BEARER, Events, Server, api, call, exchange, request},
};
use crate::{
    request::{MAX_BODY, Query},
    router::MAX_STREAMS,
    server::MAX_CONNECTIONS,
    write_deadline::WriteDeadline,
};

async fn bare_host() -> Server {
    Server::start(api(None::<FakeFirewall>, None::<FakeTrace>, None)).await
}

/// A body of `length` bytes that is one empty list.
fn padded(length: usize) -> String {
    let mut body = r#"{"entries":[]}"#.to_owned();
    body.push_str(&" ".repeat(length - body.len()));
    body
}

#[tokio::test]
async fn a_body_past_the_cap_is_refused() {
    let server = bare_host().await;
    let taken = server
        .send("POST", "/api/ebpf/blocklist", &padded(MAX_BODY))
        .await;
    assert_eq!(taken.json()["code"], "EBPF_NOT_RUNNING");
    let refused = server
        .send("POST", "/api/ebpf/blocklist", &padded(MAX_BODY + 1))
        .await;
    assert_eq!(refused.status, 413);
    assert_eq!(refused.json()["error"], "request body is too large");
}

#[tokio::test]
async fn headers_are_capped_in_number_and_size() {
    let server = bare_host().await;
    let many: String = (0..100).map(|n| format!("X-{n}: a\r\n")).collect();
    let long = format!("X-Long: {}\r\n", "a".repeat(32 * 1024));
    for extra in [many, long] {
        let request = request("GET", "/healthz", None, None);
        let request = request.replace("\r\n\r\n", &format!("\r\n{extra}\r\n"));
        let mut socket = TcpStream::connect(server.addr).await.expect("a connection");
        let reply = exchange(&mut socket, request.as_bytes()).await;
        assert_eq!(reply.expect("an answer").status, 431);
    }
}

/// Reads until the server closes; the clock is paused, so its timeouts pass at once.
async fn closed(socket: &mut TcpStream) -> Vec<u8> {
    let mut answer = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(600), socket.read_to_end(&mut answer));
    let _ = read.await.expect("the server closes the connection");
    answer
}

#[tokio::test(start_paused = true)]
async fn a_request_that_never_ends_is_dropped() {
    let server = bare_host().await;
    let mut idle = TcpStream::connect(server.addr).await.expect("a connection");
    let mut half = TcpStream::connect(server.addr).await.expect("a connection");
    half.write_all(b"GET /healthz HTTP/1.1\r\nHost: a")
        .await
        .expect("half a head");
    for socket in [&mut idle, &mut half] {
        assert!(!closed(socket).await.starts_with(b"HTTP/1.1 200"));
    }
}

#[tokio::test(start_paused = true)]
async fn a_body_that_stalls_is_answered() {
    let server = bare_host().await;
    let head = format!(
        "PUT /api/ebpf/config HTTP/1.1\r\nHost: a\r\nAuthorization: {BEARER}\r\nContent-Length: 9\r\n\r\n{{"
    );
    let mut socket = TcpStream::connect(server.addr).await.expect("a connection");
    socket.write_all(head.as_bytes()).await.expect("a head");
    let mut answer = vec![0; 1024];
    let read = tokio::time::timeout(Duration::from_secs(600), socket.read(&mut answer));
    let length = read.await.expect("an answer").expect("an answer");
    assert!(answer[..length].starts_with(b"HTTP/1.1 408"));
}

/// The body is not read, so the token is what decides.
#[tokio::test]
async fn a_refused_request_is_answered_before_its_body() {
    let server = bare_host().await;
    let head = b"PUT /api/ebpf/config HTTP/1.1\r\nHost: a\r\nContent-Length: 4000000\r\n\r\n";
    let mut socket = TcpStream::connect(server.addr).await.expect("a connection");
    let reply = tokio::time::timeout(Duration::from_secs(10), exchange(&mut socket, head));
    assert_eq!(
        reply.await.expect("in time").expect("an answer").status,
        401
    );
}

#[tokio::test]
async fn connections_past_the_cap_wait() {
    let server = bare_host().await;
    let mut held = Vec::new();
    for _ in 0..MAX_CONNECTIONS {
        held.push(TcpStream::connect(server.addr).await.expect("a connection"));
    }
    let mut waiting = TcpStream::connect(server.addr).await.expect("a connection");
    let asked = request("GET", "/healthz", None, None);
    waiting
        .write_all(asked.as_bytes())
        .await
        .expect("a request");
    let mut byte = [0];
    let early = tokio::time::timeout(Duration::from_millis(300), waiting.read(&mut byte));
    assert!(early.await.is_err(), "answered past the cap");

    held.pop();
    let late = tokio::time::timeout(Duration::from_secs(10), waiting.read(&mut byte));
    assert_eq!(late.await.expect("an answer").expect("a byte"), 1);
}

#[tokio::test]
async fn event_streams_are_capped() {
    let server = bare_host().await;
    let mut streams = Vec::new();
    for _ in 0..MAX_STREAMS {
        let events = Events::open(server.addr, "").await;
        assert_eq!(events.head.status, 200);
        streams.push(events);
    }
    let path = "/api/ebpf/stream";
    let refused = server.get(path).await;
    assert_eq!(refused.status, 503);
    assert_eq!(refused.json()["error"], "too many event stream clients");
    assert_eq!(server.get("/healthz").await.status, 200);

    // A client that leaves gives its place back.
    streams.pop();
    let free = tokio::time::timeout(Duration::from_secs(10), async {
        while Events::open(server.addr, "").await.head.status != 200 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    });
    free.await.expect("a free place");
}

#[tokio::test]
async fn stopping_ends_the_open_streams() {
    let server = bare_host().await;
    let mut events = Events::open(server.addr, "?channels=status").await;
    assert!(events.frame().await.is_some());
    let addr = server.addr;
    let started = std::time::Instant::now();
    server.stop().await.expect("a clean end");
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "drained, not timed out"
    );
    while events.frame().await.is_some() {}
    let after = TcpStream::connect(addr).await;
    assert_eq!(
        after.expect_err("nothing listens").kind(),
        io::ErrorKind::ConnectionRefused
    );
}

#[tokio::test]
async fn a_server_without_parts_says_what_is_missing() {
    let server = bare_host().await;
    let status = call(server.addr, "GET", "/api/ebpf/status", Some(BEARER), None).await;
    assert_eq!(status.json()["running"], false);
    assert_eq!(
        server.get("/api/ebpf/metrics").await.json()["code"],
        "EBPF_NOT_RUNNING"
    );
    for path in ["status", "events", "types", "policies", "enforcement-log"] {
        let reply = server.get(&format!("/api/ebpf/trace/{path}")).await;
        assert_eq!(reply.status, 503, "{path}");
        assert_eq!(reply.json()["code"], "TRACE_NOT_RUNNING", "{path}");
    }
}

/// The limits on a request and on an idle client leave a stream that is being read alone.
#[tokio::test(start_paused = true)]
async fn a_stream_outlives_the_request_limits() {
    let server = bare_host().await;
    let mut events = Events::open(server.addr, "?channels=status").await;
    loop {
        let frame = events.frame().await.expect("the stream stays open");
        if frame.starts_with(": hb ") && frame[5..].trim().parse::<u64>().expect("a number") > 150 {
            break;
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_client_that_takes_nothing_is_dropped() {
    let limit = Duration::from_secs(30);
    let (near, _far) = tokio::io::duplex(8);
    let mut stuck = WriteDeadline::new(near, limit);
    let error = stuck.write_all(&[0; 64]).await.expect_err("nobody reads");
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);

    let (near, mut far) = tokio::io::duplex(8);
    let mut slow = WriteDeadline::new(near, limit);
    let reader = tokio::spawn(async move {
        let mut taken = [0; 8];
        for _ in 0..8 {
            tokio::time::sleep(Duration::from_secs(20)).await;
            far.read_exact(&mut taken).await.expect("bytes");
        }
    });
    slow.write_all(&[0; 64]).await.expect("slow is not stuck");
    reader.await.expect("the reader");
}

#[test]
fn the_query_is_decoded() {
    let query = Query("limit=%31%30&channels=a%2Cb+c&limit=2&bad=%zz%2");
    assert_eq!(query.limit(5), 10);
    assert_eq!(query.get("channels"), "a,b c");
    assert_eq!(query.get("bad"), "%zz%2");
    assert_eq!(query.get("absent"), "");
    for bad in [
        "",
        "limit=0",
        "limit=-1",
        "limit=x",
        "limit=99999999999999999999",
    ] {
        assert_eq!(Query(bad).limit(5), 5, "{bad}");
    }
}

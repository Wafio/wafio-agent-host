//! Downloads through a local proxy that answers `CONNECT`.

use std::{net::SocketAddr, sync::Mutex};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

use super::*;

/// Records the head of each `CONNECT`, answers it with `answer` and, when that accepts, carries the bytes to `target`.
async fn connect_proxy(answer: &'static str, target: SocketAddr) -> (SocketAddr, Heads) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let heads = Heads::default();
    let seen = heads.clone();
    tokio::spawn(async move {
        loop {
            let (mut client, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(client.read_u8().await.unwrap());
            }
            seen.lock().unwrap().push(String::from_utf8(head).unwrap());
            client.write_all(answer.as_bytes()).await.unwrap();
            if answer.starts_with("HTTP/1.1 200") {
                tokio::spawn(async move {
                    let mut server = TcpStream::connect(target).await.unwrap();
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
                });
            }
        }
    });
    (address, heads)
}

type Heads = Arc<Mutex<Vec<String>>>;

const ACCEPTS: &str = "HTTP/1.1 200 Connection established\r\n\r\n";

/// One certificate under both names, and the roots that trust it.
#[expect(deprecated)] // ring, as in the client
fn certificate() -> (TlsAcceptor, RootCertStore) {
    let names = vec!["db.example".into(), "localhost".into()];
    let issued = rcgen::generate_simple_self_signed(names).unwrap();
    let certificate = issued.cert.der().clone();
    let key = PrivatePkcs8KeyDer::from(issued.signing_key.serialize_der());
    let config = ServerConfig::builder_with_provider(Arc::new(ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![certificate.clone()], PrivateKeyDer::Pkcs8(key))
        .unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(certificate).unwrap();
    (TlsAcceptor::from(Arc::new(config)), roots)
}

#[tokio::test]
async fn https_goes_through_the_proxy_and_each_redirect_is_asked_about_again() {
    let (tls, roots) = certificate();
    let direct = Server::start_with([("/file".into(), ok("data"))], Some(tls.clone())).await;
    // This machine is reached without the proxy, so the second request must not ask it.
    let to = format!("https://localhost:{}/file", direct.address.port());
    let behind = Server::start_with([("/start".into(), moved(to))], Some(tls)).await;
    let (proxy, heads) = connect_proxy(ACCEPTS, behind.address).await;
    let url = format!("http://user:p%40ss@{proxy}");
    let client = Client::trusting(roots, Limits::DEFAULT).proxied(Some(&url), None);

    let (_, body) = client.get("https://db.example/start").await.unwrap();
    assert_eq!(&body[..], b"data");
    assert_eq!(behind.requests(), ["GET /start"]);
    let heads = heads.lock().unwrap();
    assert_eq!(heads.len(), 1);
    let head = &heads[0];
    assert!(
        head.starts_with("CONNECT db.example:443 HTTP/1.1\r\n"),
        "{head}"
    );
    assert!(
        head.contains("\r\nProxy-Authorization: Basic dXNlcjpwQHNz\r\n"),
        "{head}"
    );
}

#[tokio::test]
async fn a_proxy_that_cannot_be_used_stops_the_download_without_its_password() {
    let dir = TempDir::new().unwrap();
    let nowhere = "127.0.0.1:1".parse().unwrap();
    let refusing = "HTTP/1.1 407 Proxy Authentication Required\r\n\r\n";
    let (refusing, heads) = connect_proxy(refusing, nowhere).await;
    let oversized = "HTTP/1.1 200 OK\r\nx: ";
    let oversized = format!("{oversized}{}", "a".repeat(20_000)).leak();
    let (oversized, _) = connect_proxy(oversized, nowhere).await;
    for (proxy, wanted) in [
        (format!("http://user:secret@{refusing}"), "HTTP 407"),
        (format!("user:secret@{oversized}"), "too long"),
        ("socks5://user:secret@127.0.0.1:1".into(), "socks5"),
    ] {
        // Both providers: the probe of DB-IP and the download of MaxMind.
        for key in [None, Some("KEY".to_owned())] {
            let mut request = request(dir.path(), "https://db.example");
            request.proxy = Some(proxy.clone());
            request.maxmind_key = key;
            let error = run(&request).await.unwrap_err();
            let shown = format!("{error} {error:?}");
            assert!(shown.contains(wanted), "{shown}");
            assert!(
                !shown.contains("secret") && !shown.contains("KEY"),
                "{shown}"
            );
        }
    }
    assert!(!heads.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_silent_proxy_times_out_and_plain_http_does_not_ask_it() {
    // Connections queue on a listener nobody accepts from.
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = silent.local_addr().unwrap().to_string();
    let wait = Duration::from_millis(100);
    let limits = Limits {
        probe: wait,
        download: wait,
        ..Limits::DEFAULT
    };
    let client = Client::system(limits).proxied(Some(&proxy), None);
    assert_eq!(
        reason(client.head("https://db.example/db").await),
        "timed out"
    );
    assert_eq!(
        reason(client.get("https://db.example/db").await),
        "timed out"
    );

    let server = Server::start([("/db".into(), ok("data"))]).await;
    let client = Client::system(Limits::DEFAULT).proxied(Some(&proxy), None);
    let (_, body) = client.get(&format!("{}/db", server.url())).await.unwrap();
    assert_eq!(&body[..], b"data");
}

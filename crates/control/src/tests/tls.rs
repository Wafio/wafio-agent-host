//! The real transport: a control plane with mutual TLS on the loopback.

use std::{fs, net::SocketAddr, sync::Arc, time::Duration};

use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::{
    net::TcpListener,
    sync::mpsc,
    time::{Instant, timeout},
};
use tokio_stream::{StreamExt, wrappers::UnboundedReceiverStream};
use tokio_util::sync::CancellationToken;
use tonic::{
    Request, Response, Status, Streaming,
    transport::{Certificate, Identity, Server, ServerTlsConfig, server::TcpIncoming},
};
use wafio_host_proto::agent::v1::{
    AgentMessage, MalwareDatabaseChunk, MalwareDatabaseRequest, ServerMessage,
    agent_control_server::{AgentControl, AgentControlServer},
    agent_message::Kind,
};

use super::{
    downstream::{command, welcome},
    fakes::{Report, Sink, body, lock, parts, settings},
};
use crate::{
    Link, SetupError, StreamSettings, TlsFiles,
    dial::Dialer,
    run,
    stream::{Connection, Dial},
};

const PATIENCE: Duration = Duration::from_secs(10);

/// A CA, the server's certificate, and the agent's files.
struct Pki {
    ca: String,
    server: (String, String),
    files: TlsFiles,
    dir: TempDir,
}

fn pki() -> Pki {
    let ca_key = KeyPair::generate().expect("key");
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = params.self_signed(&ca_key).expect("CA").pem();
    let issuer = Issuer::new(params, ca_key);
    let leaf = |name: &str| {
        let key = KeyPair::generate().expect("key");
        let params = CertificateParams::new(vec![name.into()]).expect("name");
        let cert = params.signed_by(&key, &issuer).expect("certificate");
        (cert.pem(), key.serialize_pem())
    };
    let server = leaf("127.0.0.1");
    let (cert, key) = leaf("edge-1");
    let dir = TempDir::new().expect("directory");
    let files = TlsFiles {
        cert: dir.path().join("agent.crt"),
        key: dir.path().join("agent.key"),
        ca: dir.path().join("ca.crt"),
    };
    fs::write(&files.cert, cert).expect("write");
    fs::write(&files.key, key).expect("write");
    fs::write(&files.ca, &ca).expect("write");
    Pki {
        ca,
        server,
        files,
        dir,
    }
}

type Downstream = mpsc::UnboundedSender<Result<ServerMessage, Status>>;
type Peer = (Streaming<AgentMessage>, Downstream);

struct Control(mpsc::UnboundedSender<Peer>);

#[tonic::async_trait]
impl AgentControl for Control {
    type StreamStream = UnboundedReceiverStream<Result<ServerMessage, Status>>;
    type DownloadMalwareDatabaseStream = tokio_stream::Empty<Result<MalwareDatabaseChunk, Status>>;

    async fn download_malware_database(
        &self,
        _: Request<MalwareDatabaseRequest>,
    ) -> Result<Response<Self::DownloadMalwareDatabaseStream>, Status> {
        Err(Status::unimplemented("not for this agent"))
    }

    async fn stream(
        &self,
        request: Request<Streaming<AgentMessage>>,
    ) -> Result<Response<Self::StreamStream>, Status> {
        let (messages, downstream) = mpsc::unbounded_channel();
        let peer = (request.into_inner(), messages);
        self.0
            .send(peer)
            .map_err(|_| Status::unavailable("the test is over"))?;
        Ok(Response::new(UnboundedReceiverStream::new(downstream)))
    }
}

/// Serves with `server`'s certificate and asks for one that `client_ca` signed.
fn control_plane(server: &Pki, client_ca: &str) -> (SocketAddr, mpsc::UnboundedReceiver<Peer>) {
    let incoming = TcpIncoming::bind("127.0.0.1:0".parse().expect("address")).expect("bind");
    let address = incoming.local_addr().expect("address");
    let tls = ServerTlsConfig::new()
        .identity(Identity::from_pem(&server.server.0, &server.server.1))
        .client_ca_root(Certificate::from_pem(client_ca));
    let (peers, accepted) = mpsc::unbounded_channel();
    let server = Server::builder().tls_config(tls).expect("server TLS");
    tokio::spawn(server.serve_with_incoming(AgentControlServer::new(Control(peers)), incoming));
    (address, accepted)
}

fn settings_for(pki: &Pki, address: SocketAddr) -> StreamSettings {
    StreamSettings {
        server: address.to_string(),
        tls: pki.files.clone(),
        ..settings()
    }
}

/// Sends the receipt of a telemetry batch.
fn confirm(messages: &Downstream, batch: &Value) {
    let receipt = json!({"batch_id": batch["batch_id"], "process_accepted": true});
    let receipt = command("ebpf:telemetry:receipt", &receipt.to_string());
    let _ = messages.send(Ok(receipt));
}

async fn next(upstream: &mut Streaming<AgentMessage>) -> Kind {
    let message = timeout(PATIENCE, upstream.next()).await.expect("in time");
    let message = message.expect("the stream is open").expect("a message");
    message.kind.expect("a kind")
}

#[tokio::test]
async fn the_stream_runs_over_mutual_tls() {
    let pki = pki();
    let (address, mut peers) = control_plane(&pki, &pki.ca);
    let (source, sink) = parts();
    source.queue_events(1);
    let link = Link::default();
    let stop = CancellationToken::new();
    let task = tokio::spawn(run(
        settings_for(&pki, address),
        source.clone(),
        sink.clone(),
        Arc::new(Report::default()),
        link.clone(),
        stop.clone(),
    ));
    let (mut upstream, messages) = timeout(PATIENCE, peers.recv())
        .await
        .expect("in time")
        .expect("a stream");
    let Kind::Hello(hello) = next(&mut upstream).await else {
        panic!("the hello goes first");
    };
    assert_eq!(hello.host_key, "host-key");
    messages.send(Ok(welcome())).expect("send");
    messages.send(Ok(command("bundle-1", "{}"))).expect("send");

    let (mut events, mut applied) = (false, false);
    while !(events && applied) {
        let Kind::Ack(ack) = next(&mut upstream).await else {
            continue;
        };
        if ack.command_id == "bundle-1" {
            applied = ack.ok;
        }
        if ack.command_id == "ebpf:telemetry:v2" {
            let batch = body(&ack);
            events |= !batch["trace_events"].is_null();
            confirm(&messages, &batch);
        }
    }
    assert!(link.connected());
    assert_eq!(lock(&sink.pins).last(), Some(&vec![address]));
    // The welcome proved the address, which is saved beside the stream's work.
    let saved = async {
        while *lock(&sink.verified) != [address] {
            tokio::task::yield_now().await;
        }
    };
    timeout(PATIENCE, saved).await.expect("saved");

    stop.cancel();
    // Keeps confirming what the stop flushes.
    let confirming = tokio::spawn(async move {
        while let Some(Ok(message)) = upstream.next().await {
            if let Some(Kind::Ack(ack)) = message.kind
                && ack.command_id == "ebpf:telemetry:v2"
            {
                confirm(&messages, &body(&ack));
            }
        }
    });
    timeout(PATIENCE, task)
        .await
        .expect("stops")
        .expect("no panic")
        .expect("settings are good");
    confirming.abort();
}

#[tokio::test]
async fn dns_answers_stay_provisional_until_the_handshake_passes() {
    let ours = pki();
    let other = pki();
    // Presents a certificate of another CA, as a host behind a forged answer would.
    let (impostor, mut peers) = control_plane(&other, &ours.ca);
    let gone: SocketAddr = "127.0.0.1:1".parse().expect("address");
    let sink = Arc::new(Sink::default());
    // As a restore leaves them: the saved endpoint, and an answer that proved nothing.
    *lock(&sink.verified) = vec![gone];
    *lock(&sink.pinned) = vec![gone, impostor];
    let mut dialer = Dialer::new(&settings_for(&ours, impostor), sink.clone()).expect("settings");
    let refused = dialer.dial().await.err().expect("no connection");
    assert!(refused.contains("unreachable"), "{refused}");
    assert_eq!(*lock(&sink.pins), [vec![impostor, gone], vec![gone]]);
    assert_eq!(*lock(&sink.pinned), [gone]);
    assert_eq!(*lock(&sink.verified), [gone]);
    assert!(
        peers.try_recv().is_err(),
        "nothing was sent to the impostor"
    );

    // The real one passes; the old one goes once the welcome has proven the new one.
    let (address, _peers) = control_plane(&ours, &ours.ca);
    let mut dialer = Dialer::new(&settings_for(&ours, address), sink.clone()).expect("settings");
    dialer.dial().await.expect("connected");
    assert_eq!(*lock(&sink.pinned), [address, gone]);
    assert_eq!(*lock(&sink.verified), [gone]);
    dialer.welcomed().await;
    assert_eq!(*lock(&sink.verified), [address]);
    dialer.dial().await.expect("connected");
    assert_eq!(*lock(&sink.pinned), [address]);
}

#[tokio::test]
async fn an_answer_that_does_not_name_the_address_that_passed_is_not_kept_with_it() {
    let ours = pki();
    let (address, _peers) = control_plane(&ours, &ours.ca);
    let other: SocketAddr = "127.0.0.1:1".parse().expect("address");
    let sink = Arc::new(Sink::default());
    *lock(&sink.verified) = vec![address, other];
    *lock(&sink.pinned) = vec![address, other];
    let mut dialer = Dialer::new(&settings_for(&ours, other), sink.clone()).expect("settings");
    dialer.dial().await.expect("connected");
    assert_eq!(*lock(&sink.verified), [address]);
}

#[tokio::test]
async fn a_client_the_control_plane_does_not_know_gets_no_stream() {
    let ours = pki();
    let other = pki();
    let (address, mut peers) = control_plane(&ours, &other.ca);
    let sink = Arc::new(Sink::default());
    let mut dialer = Dialer::new(&settings_for(&ours, address), sink).expect("settings");
    // TLS 1.3 refuses a client certificate after the client's handshake is done.
    if let Ok(connection) = dialer.dial().await {
        assert!(
            timeout(PATIENCE, connection.inbound)
                .await
                .expect("in time")
                .is_err()
        );
    }
    assert!(peers.try_recv().is_err());
}

#[test]
fn an_address_without_a_port_is_refused_at_the_start() {
    let settings = StreamSettings {
        server: "127.0.0.1".into(),
        ..settings()
    };
    let refused = Dialer::new(&settings, Arc::new(Sink::default())).err();
    assert!(matches!(refused, Some(SetupError::Server(_))));
}

#[test]
fn the_certificate_files_are_read_off_the_async_workers() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(1)
        .enable_all()
        .build()
        .expect("a runtime");
    runtime.block_on(async {
        let (release, held) = std::sync::mpsc::channel::<()>();
        let busy = tokio::task::spawn_blocking(move || held.recv());
        let pki = pki();
        let mut settings = settings_for(&pki, "127.0.0.1:9090".parse().expect("address"));
        settings.tls.cert = pki.dir.path().join("missing");
        let sink = Arc::new(Sink::default());
        let mut dialer = Dialer::new(&settings, sink).expect("the address is good");
        let mut dial = std::pin::pin!(dialer.dial());
        // Read on this thread, the missing file would fail the dial at once.
        tokio::select! {
            biased;
            _ = &mut dial => panic!("read on an async worker"),
            () = tokio::task::yield_now() => {}
        }
        release.send(()).expect("still busy");
        assert!(dial.await.is_err());
        busy.await.expect("released").expect("released");
    });
}

#[tokio::test]
async fn files_no_dial_can_use_fail_the_dial() {
    let pki = pki();
    let good = settings_for(&pki, "127.0.0.1:9090".parse().expect("address"));
    let failed = |settings: StreamSettings| async move {
        let sink = Arc::new(Sink::default());
        let mut dialer = Dialer::new(&settings, sink).expect("the address is good");
        dialer.dial().await.err().expect("refused")
    };
    let mut settings = good.clone();
    settings.tls.cert = pki.dir.path().join("missing");
    let error = failed(settings).await;
    assert!(
        error.starts_with("read ") && error.contains("missing"),
        "{error}"
    );

    let mut settings = good.clone();
    settings.tls.ca = pki.files.key.clone();
    let error = failed(settings).await;
    assert!(error.starts_with("invalid TLS identity"), "{error}");

    let other = self::pki();
    let mut settings = good;
    settings.tls.key = other.files.key.clone();
    let error = failed(settings).await;
    assert!(error.starts_with("invalid TLS identity"), "{error}");
    assert!(!error.contains("PRIVATE"));
}

#[tokio::test]
async fn renewed_files_are_used_at_the_next_dial() {
    let ours = pki();
    let other = pki();
    let (address, mut peers) = control_plane(&ours, &ours.ca);
    let files = &ours.files;
    let read = |path| fs::read(path).expect("read");
    let good = (read(&files.cert), read(&files.key));
    fs::remove_file(&files.cert).expect("remove");
    let sink = Arc::new(Sink::default());
    let mut dialer = Dialer::new(&settings_for(&ours, address), sink).expect("settings");
    assert!(dialer.dial().await.is_err());

    // A certificate the control plane does not know, as an old one.
    fs::copy(&other.files.cert, &files.cert).expect("copy");
    fs::copy(&other.files.key, &files.key).expect("copy");
    if let Ok(connection) = dialer.dial().await {
        let opened = timeout(PATIENCE, connection.inbound).await;
        assert!(opened.expect("in time").is_err());
    }

    fs::write(&files.cert, good.0).expect("write");
    fs::write(&files.key, good.1).expect("write");
    let Connection {
        outbound: _outbound,
        inbound,
    } = dialer.dial().await.expect("connected");
    let opened = timeout(PATIENCE, inbound).await;
    assert!(opened.expect("in time").is_ok());
    assert!(peers.try_recv().is_ok());
}

#[tokio::test]
async fn a_failed_lookup_keeps_the_other_proven_endpoints() {
    let pki = pki();
    let (address, _peers) = control_plane(&pki, &pki.ca);
    let second: SocketAddr = "127.0.0.1:1".parse().expect("address");
    let sink = Arc::new(Sink::default());
    *lock(&sink.verified) = vec![address, second];
    *lock(&sink.pinned) = vec![address, second];
    let mut settings = settings_for(&pki, address);
    // A name reserved to never resolve, as when DNS is blocked.
    settings.server = format!("control-plane.invalid:{}", address.port());
    settings.server_name = Some("127.0.0.1".into());
    let mut dialer = Dialer::new(&settings, sink.clone()).expect("settings");
    dialer.dial().await.expect("connected");
    assert_eq!(*lock(&sink.verified), [address, second]);
    assert_eq!(*lock(&sink.pinned), [address, second]);
    // No answer names another address of this control plane: only the proven one is kept.
    dialer.welcomed().await;
    assert_eq!(*lock(&sink.verified), [address]);
    assert_eq!(*lock(&sink.pinned), [address, second]);
}

#[tokio::test]
async fn a_control_plane_that_moved_is_dialled_where_its_name_points() {
    let pki = pki();
    let (named, _named_peers) = control_plane(&pki, &pki.ca);
    let (last, _last_peers) = control_plane(&pki, &pki.ca);
    let sink = Arc::new(Sink::default());
    *lock(&sink.verified) = vec![last];
    let mut dialer = Dialer::new(&settings_for(&pki, named), sink.clone()).expect("settings");
    dialer.dial().await.expect("connected");
    assert_eq!(*lock(&sink.verified), [last]);
    dialer.welcomed().await;
    assert_eq!(*lock(&sink.verified), [named]);
}

#[tokio::test]
async fn of_a_full_saved_list_the_proven_address_stays_beside_the_answer() {
    let pki = pki();
    let (address, _peers) = control_plane(&pki, &pki.ca);
    let sink = Arc::new(Sink::default());
    // All gone, as after a move of the control plane.
    let gone = |last| SocketAddr::from(([127, 0, 0, last], 1));
    *lock(&sink.verified) = (2..18).map(gone).collect();
    let mut dialer = Dialer::new(&settings_for(&pki, address), sink.clone()).expect("settings");
    dialer.dial().await.expect("connected");
    assert_eq!(*lock(&sink.pinned), [address, gone(2)]);
    dialer.welcomed().await;
    assert_eq!(*lock(&sink.verified), [address]);
}

#[tokio::test(start_paused = true)]
async fn a_peer_that_says_nothing_ends_the_dial() {
    let pki = pki();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((socket, _)) = listener.accept().await {
            held.push(socket);
        }
    });
    let sink = Arc::new(Sink::default());
    let mut dialer = Dialer::new(&settings_for(&pki, address), sink).expect("settings");
    let started = Instant::now();
    assert!(dialer.dial().await.is_err());
    assert!(
        started.elapsed() <= Duration::from_secs(6),
        "{:?}",
        started.elapsed()
    );
}

#[test]
fn the_host_key_is_not_printed() {
    assert!(!format!("{:?}", settings()).contains("host-key"));
}

//! The real transport: a control plane with mutual TLS on the loopback.

use std::{fs, net::SocketAddr, sync::Arc, time::Duration};

use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::{sync::mpsc, time::timeout};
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
use crate::{Link, SetupError, StreamSettings, TlsFiles, dial::Dialer, run, stream::Dial};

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
    // What passed the handshake is what stays pinned.
    assert_eq!(lock(&sink.pins).last(), Some(&vec![address]));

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
    *lock(&sink.pinned) = vec![gone];
    let mut dialer = Dialer::new(&settings_for(&ours, impostor), sink.clone()).expect("settings");
    let refused = dialer.dial().await.err().expect("no connection");
    assert!(refused.contains("unreachable"), "{refused}");
    assert_eq!(
        *lock(&sink.pins),
        [vec![], vec![gone, impostor], vec![gone]]
    );
    assert_eq!(*lock(&sink.pinned), [gone]);
    assert!(lock(&sink.verified).is_empty(), "nothing passed");
    assert!(
        peers.try_recv().is_err(),
        "nothing was sent to the impostor"
    );

    // The real one passes, takes the first place, and the silent old one goes.
    let (address, _peers) = control_plane(&ours, &ours.ca);
    let mut dialer = Dialer::new(&settings_for(&ours, address), sink.clone()).expect("settings");
    dialer.dial().await.expect("connected");
    assert_eq!(*lock(&sink.pinned), [address]);
    assert_eq!(*lock(&sink.verified), [vec![address]]);
}

#[tokio::test]
async fn an_answer_that_does_not_name_the_address_that_passed_is_not_kept_with_it() {
    let ours = pki();
    let (address, _peers) = control_plane(&ours, &ours.ca);
    let unproven: SocketAddr = "127.0.0.1:1".parse().expect("address");
    let sink = Arc::new(Sink::default());
    // What a start leaves pinned: the saved address and what the resolver said since.
    *lock(&sink.pinned) = vec![address, unproven];
    let mut dialer = Dialer::new(&settings_for(&ours, unproven), sink.clone()).expect("settings");
    dialer.dial().await.expect("connected");
    assert_eq!(*lock(&sink.verified), [vec![address]]);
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

fn refused(settings: &StreamSettings) -> SetupError {
    let sink = Arc::new(Sink::default());
    Dialer::new(settings, sink).err().expect("refused")
}

#[test]
fn settings_no_retry_can_repair_are_refused_at_the_start() {
    let pki = pki();
    let good = settings_for(&pki, "127.0.0.1:9090".parse().expect("address"));
    let mut settings = good.clone();
    settings.server = "127.0.0.1".into();
    assert!(matches!(refused(&settings), SetupError::Server(_)));

    let mut settings = good.clone();
    settings.tls.cert = pki.dir.path().join("missing");
    assert!(matches!(refused(&settings), SetupError::Tls { .. }));

    let mut settings = good.clone();
    settings.tls.ca = pki.files.key.clone();
    assert!(matches!(refused(&settings), SetupError::Identity(_)));

    let other = self::pki();
    let mut settings = good;
    settings.tls.key = other.files.key.clone();
    let error = refused(&settings);
    assert!(matches!(error, SetupError::Identity(_)), "{error}");
    assert!(!error.to_string().contains("PRIVATE"));
}

#[test]
fn the_host_key_is_not_printed() {
    assert!(!format!("{:?}", settings()).contains("host-key"));
}

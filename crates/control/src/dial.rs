//! Dials the control plane, on the endpoints the dataplane passes and no other.

use std::{net::SocketAddr, sync::Arc, time::Duration};

use tokio::{sync::mpsc, time::timeout};
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::{Channel, ClientTlsConfig, Endpoint, Uri};
use wafio_host_proto::AgentControlClient;

use crate::{
    BundleSink, SetupError, StreamSettings, TlsFiles,
    endpoint::{MAX_ENDPOINTS, Server},
    interfaces::off_task,
    stream::{Connection, Dial, Inbound},
    tls::{chain, client_config},
};

pub(crate) const DIAL_TIMEOUT: Duration = Duration::from_secs(5);
pub(crate) const KEEPALIVE: Duration = Duration::from_secs(30);
pub(crate) const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(10);
/// Messages waiting for the transport; a full queue holds the sender back.
pub(crate) const QUEUE: usize = 4;

pub(crate) struct Dialer {
    server: Server,
    files: TlsFiles,
    /// What the server certificate must be issued for.
    name: String,
    sink: Arc<dyn BundleSink>,
    /// Endpoints that completed a handshake, the last one first.
    verified: Vec<SocketAddr>,
    /// Whether what an earlier run saved has been read into `verified`.
    seeded: bool,
}

impl Dialer {
    pub(crate) fn new(
        settings: &StreamSettings,
        sink: Arc<dyn BundleSink>,
    ) -> Result<Self, SetupError> {
        let server = Server::parse(&settings.server)
            .ok_or_else(|| SetupError::Server(settings.server.clone()))?;
        let name = settings
            .server_name
            .clone()
            .unwrap_or_else(|| server.name().into());
        Ok(Self {
            server,
            files: settings.tls.clone(),
            name,
            sink,
            verified: Vec::new(),
            seeded: false,
        })
    }

    async fn pin(&self, endpoints: Vec<SocketAddr>) -> Vec<SocketAddr> {
        let pinned = off_task(&self.sink, move |sink| sink.pin_control_plane(&endpoints)).await;
        pinned.unwrap_or_default()
    }

    async fn channel(&mut self) -> Result<Channel, String> {
        // Read at each dial: a renewed file is used, and a missing one is waited for.
        let tls = client_config(&self.files, &self.name).map_err(|error| error.to_string())?;
        let origin: Uri = format!("https://{}", self.server.authority())
            .parse()
            .map_err(|error| format!("control plane address: {error}"))?;
        if !self.seeded {
            // What is pinned may hold DNS answers that proved nothing; only the saved endpoints did.
            let saved = off_task(&self.sink, |sink| sink.save_control_plane(&[])).await;
            self.verified = saved.unwrap_or_default();
            // Leaves room for the answers of a control plane that moved.
            self.verified.truncate(MAX_ENDPOINTS / 2);
            self.seeded = true;
        }
        // The dataplane must pass the control plane before the stream exists,
        // so that a deny-all policy or a blocklist never cuts it.
        let resolved = self.server.resolve().await.unwrap_or_else(|error| {
            tracing::warn!(
                "[ebpf-grpc] control-plane pass-through not refreshed (keeping previous): {error}"
            );
            Vec::new()
        });
        let targets = self.pin(self.provisional(&resolved)).await;
        if targets.is_empty() {
            return connect(Endpoint::from(origin.clone()), origin, tls).await;
        }
        let mut failure = String::new();
        for target in targets {
            let endpoint = Endpoint::from_shared(format!("https://{target}"))
                .map_err(|error| chain(&error))?;
            match connect(endpoint, origin.clone(), tls.clone()).await {
                Ok(channel) => {
                    self.keep(target, &resolved).await;
                    return Ok(channel);
                }
                Err(error) => failure = format!("{target}: {error}"),
            }
        }
        // Nothing answered as the control plane: take the new answers out again.
        if !self.verified.is_empty() {
            self.pin(self.verified.clone()).await;
        }
        Err(format!(
            "control plane unreachable on pinned endpoints: {failure}"
        ))
    }

    /// What to pin for this attempt: DNS answers join the verified endpoints, they do not replace them.
    fn provisional(&self, resolved: &[SocketAddr]) -> Vec<SocketAddr> {
        if resolved.is_empty() {
            return Vec::new();
        }
        let mut wanted = self.verified.clone();
        wanted.extend(
            resolved
                .iter()
                .filter(|answer| !self.verified.contains(answer)),
        );
        wanted.truncate(MAX_ENDPOINTS);
        wanted
    }

    /// `target` completed the handshake: it stays. Earlier ones stay with it only while DNS names them and `target`, for
    /// an answer without `target` may not be the control plane's.
    async fn keep(&mut self, target: SocketAddr, resolved: &[SocketAddr]) {
        let named = resolved.contains(&target);
        // A failed lookup says nothing about the others.
        self.verified.retain(|known| {
            *known != target && (resolved.is_empty() || (named && resolved.contains(known)))
        });
        self.verified.insert(0, target);
        // Leaves room for the answers of a control plane that moved.
        self.verified.truncate(MAX_ENDPOINTS / 2);
        let verified = self.verified.clone();
        off_task(&self.sink, move |sink| {
            sink.save_control_plane(&verified);
            sink.pin_control_plane(&verified);
        })
        .await;
    }
}

async fn connect(endpoint: Endpoint, origin: Uri, tls: ClientTlsConfig) -> Result<Channel, String> {
    let endpoint = endpoint
        .origin(origin)
        .tls_config(tls)
        .map_err(|error| chain(&error))?
        .http2_keep_alive_interval(KEEPALIVE)
        .keep_alive_timeout(KEEPALIVE_TIMEOUT);
    match timeout(DIAL_TIMEOUT, endpoint.connect()).await {
        Ok(connected) => connected.map_err(|error| chain(&error)),
        Err(_) => Err("connect timed out".into()),
    }
}

impl Dial for Dialer {
    async fn dial(&mut self) -> Result<Connection, String> {
        let channel = self.channel().await?;
        let (outbound, requests) = mpsc::channel(QUEUE);
        let mut client = AgentControlClient::new(channel);
        // The response headers come with the control plane's first message, after the hello.
        let inbound = Box::pin(async move {
            let response = client.stream(ReceiverStream::new(requests)).await?;
            Ok(Box::pin(response.into_inner()) as Inbound)
        });
        Ok(Connection { outbound, inbound })
    }
}

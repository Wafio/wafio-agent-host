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
    /// The address the control plane last answered on; at first, the one an earlier run saved.
    proven: Option<SocketAddr>,
    /// The last DNS answer that reached the dataplane.
    answer: Option<Vec<SocketAddr>>,
    /// Dials since the last welcome.
    attempts: usize,
    /// The pinned address of the channel that is open.
    pub(crate) current: Option<SocketAddr>,
    /// Whether what an earlier run saved has been read into `proven`.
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
            proven: None,
            answer: None,
            attempts: 0,
            current: None,
            seeded: false,
        })
    }

    async fn pin(&self, endpoints: Vec<SocketAddr>) -> Vec<SocketAddr> {
        let pinned = off_task(&self.sink, move |sink| sink.pin_control_plane(&endpoints)).await;
        pinned.unwrap_or_default()
    }

    async fn channel(&mut self) -> Result<Channel, String> {
        // Read at each dial: a renewed file is used, and a missing one is waited for.
        // Off the async workers, which a slow disk must not hold.
        let (files, name) = (self.files.clone(), self.name.clone());
        let tls = tokio::task::spawn_blocking(move || client_config(&files, &name))
            .await
            .map_err(|error| error.to_string())?
            .map_err(|error| error.to_string())?;
        let origin: Uri = format!("https://{}", self.server.authority())
            .parse()
            .map_err(|error| format!("control plane address: {error}"))?;
        self.seed().await;
        self.current = None;
        // The dataplane must pass the control plane before the stream exists,
        // so that a deny-all policy or a blocklist never cuts it.
        let resolved = self.server.resolve().await.unwrap_or_else(|error| {
            tracing::warn!(
                "[ebpf-grpc] control-plane pass-through not refreshed (keeping previous): {error}"
            );
            Vec::new()
        });
        let answered = !resolved.is_empty();
        let pinned = self.refresh(resolved).await;
        if pinned.is_empty() {
            return connect(Endpoint::from(origin.clone()), origin, tls).await;
        }
        let order = dial_order(pinned, self.proven, self.answer.as_deref(), self.attempts);
        self.attempts = self.attempts.wrapping_add(1);
        let mut failure = String::new();
        for target in order {
            let endpoint = Endpoint::from_shared(format!("https://{target}"))
                .map_err(|error| chain(&error))?;
            match connect(endpoint, origin.clone(), tls.clone()).await {
                Ok(channel) => {
                    self.current = Some(target);
                    return Ok(channel);
                }
                Err(error) => failure = format!("{target}: {error}"),
            }
        }
        // Nothing answered as the control plane: take the new answers out again.
        let kept = self.to_save();
        if answered && !kept.is_empty() {
            self.pin(kept).await;
        }
        Err(format!(
            "control plane unreachable on pinned endpoints: {failure}"
        ))
    }

    /// What is pinned may hold DNS answers that proved nothing; only the saved address did.
    async fn seed(&mut self) {
        if self.seeded {
            return;
        }
        let saved = off_task(&self.sink, |sink| sink.save_control_plane(&[])).await;
        self.proven = saved.unwrap_or_default().first().copied();
        self.seeded = true;
    }

    /// Pins a DNS answer beside the proven address, and returns what the dataplane passes now. An empty answer changes
    /// nothing.
    pub(crate) async fn refresh(&mut self, resolved: Vec<SocketAddr>) -> Vec<SocketAddr> {
        let wanted = self.with_proven(&resolved);
        let pinned = self.pin(wanted.clone()).await;
        if !resolved.is_empty() && pinned == wanted {
            self.answer = Some(resolved);
            self.save().await;
        }
        pinned
    }

    /// The answer, with the proven address last when the answer does not name it. A full answer gives up its last one.
    fn with_proven(&self, answer: &[SocketAddr]) -> Vec<SocketAddr> {
        let mut wanted = answer.to_vec();
        if let Some(proven) = self.proven
            && !wanted.is_empty()
            && !wanted.contains(&proven)
        {
            wanted.truncate(MAX_ENDPOINTS - 1);
            wanted.push(proven);
        }
        wanted
    }

    /// The proven address, then the rest of an answer that names it: more addresses of the same control plane. Empty
    /// until one is proven.
    fn to_save(&self) -> Vec<SocketAddr> {
        let Some(proven) = self.proven else {
            return Vec::new();
        };
        let mut saved = vec![proven];
        if let Some(answer) = &self.answer
            && answer.contains(&proven)
        {
            saved.extend(answer.iter().filter(|&&other| other != proven));
        }
        saved
    }

    /// An empty list saves nothing.
    async fn save(&self) {
        let saved = self.to_save();
        off_task(&self.sink, move |sink| {
            sink.save_control_plane(&saved);
        })
        .await;
    }
}

/// The order of one attempt. The proven address goes first while the last answer names it or there is none: a control
/// plane that moved is dialed where its name points now. Each attempt without a welcome starts one address later.
pub(crate) fn dial_order(
    mut pinned: Vec<SocketAddr>,
    proven: Option<SocketAddr>,
    answer: Option<&[SocketAddr]>,
    attempt: usize,
) -> Vec<SocketAddr> {
    let first = proven.filter(|proven| answer.is_none_or(|answer| answer.contains(proven)));
    if let Some(index) = first.and_then(|first| pinned.iter().position(|&end| end == first)) {
        pinned[..=index].rotate_right(1);
    }
    if !pinned.is_empty() {
        let start = attempt % pinned.len();
        pinned.rotate_left(start);
    }
    pinned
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

    async fn welcomed(&mut self) {
        self.attempts = 0;
        if let Some(address) = self.current {
            self.proven = Some(address);
            self.save().await;
        }
    }
}

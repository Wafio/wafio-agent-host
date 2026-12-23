//! Connects, says hello, runs the loops of one stream, and starts over when it ends.

use std::{
    convert::Infallible,
    future::Future,
    pin::{Pin, pin},
    sync::{Arc, Mutex, MutexGuard, PoisonError, atomic::AtomicBool},
    time::Duration,
};

use tokio::{
    sync::{Notify, mpsc, oneshot},
    time::{Instant, sleep, timeout},
};
use tokio_stream::Stream;
use tokio_util::sync::CancellationToken;
use tonic::Status;
use wafio_host_proto::agent::v1::{
    AgentMessage, CommandAck, Hello, ServerMessage, agent_message::Kind,
};
use wafio_host_trace_rules::{FilterState, StreamFilter};

use crate::{
    BundleSink, Compression, HostReport, Link, SetupError, StreamSettings, TelemetrySource,
    backoff::{Backoff, jitter},
    demand::Demand,
    dial::Dialer,
    interfaces::off_task,
    retention::Retention,
};

/// What the agent announces in its hello.
pub const FEATURES: &[&str] = &[
    "telemetry_demand",
    "trace_forward_filter",
    "correlation_enforcement",
];
const POLICY_SOURCE_ID: &str = "ebpf:policy_source";
const DEFAULT_POLICY_SOURCE: &str = r#"{"source":"default"}"#;
/// How long a stop waits for the sink to take the filter off, out of `FINAL_FLUSH`.
const FILTER_OFF: Duration = Duration::from_millis(500);

pub(crate) type Inbound = Pin<Box<dyn Stream<Item = Result<ServerMessage, Status>> + Send>>;

/// Resolves once the control plane answers.
pub(crate) type Opening = Pin<Box<dyn Future<Output = Result<Inbound, Status>> + Send>>;

/// One open stream.
pub(crate) struct Connection {
    pub outbound: mpsc::Sender<AgentMessage>,
    pub inbound: Opening,
}

pub(crate) trait Dial: Send {
    fn dial(&mut self) -> impl Future<Output = Result<Connection, String>> + Send;
    /// The control plane welcomed the stream of the last dial, which only it can have done.
    fn welcomed(&mut self) -> impl Future<Output = ()> + Send;
}

/// What the stream works with, for every connection.
pub(crate) struct Agent {
    pub settings: StreamSettings,
    pub source: Arc<dyn TelemetrySource>,
    pub sink: Arc<dyn BundleSink>,
    pub report: Arc<dyn HostReport>,
    pub link: Link,
    pub filter_turn: Arc<tokio::sync::Mutex<()>>,
}

impl Agent {
    /// Hands `filter` to the sink. Filters arrive in the order given, also when a caller stops waiting for one.
    pub(crate) async fn set_filter(&self, filter: StreamFilter) {
        let turn = self.filter_turn.clone().lock_owned().await;
        off_task(&self.sink, move |sink| {
            sink.forward_filter(filter);
            drop(turn);
        })
        .await;
    }

    /// A stop does not wait long for a busy sink.
    pub(crate) async fn filter_off_at_stop(&self) {
        if timeout(FILTER_OFF, self.set_filter(StreamFilter::Off))
            .await
            .is_err()
        {
            tracing::warn!(
                "[ebpf-grpc] stopping: the forward filter was busy for {FILTER_OFF:?} and stays on: the events it holds \
                 back are not sent; the firewall and the trace policies are not affected"
            );
        }
    }

    /// Runs `f` on the retention, then reports what it lost outside the lock.
    pub(crate) fn retention<T>(&self, f: impl FnOnce(&mut Retention, Instant) -> T) -> T {
        let (out, lost) = {
            let mut state = self.link.state();
            let out = f(&mut state.retention, Instant::now());
            (out, state.retention.take_lost())
        };
        if let Some(lost) = lost {
            self.source.note_lost(&lost);
        }
        out
    }
}

/// The state of one stream; retention and counters live in the [`Link`].
pub(crate) struct Session<'a> {
    pub agent: &'a Agent,
    pub outbound: mpsc::Sender<AgentMessage>,
    demand: Mutex<Demand>,
    /// Sends the slow part at once.
    pub kick: Notify,
    pub stopping: AtomicBool,
    pub filter: Mutex<(FilterState, String)>,
    /// Taken by the first welcome.
    pub welcome: Mutex<Option<oneshot::Sender<()>>>,
}

impl<'a> Session<'a> {
    pub(crate) fn new(agent: &'a Agent, outbound: mpsc::Sender<AgentMessage>) -> Self {
        Self {
            agent,
            outbound,
            demand: Mutex::default(),
            kick: Notify::new(),
            stopping: AtomicBool::new(false),
            filter: Mutex::default(),
            welcome: Mutex::default(),
        }
    }

    pub(crate) fn demand(&self) -> MutexGuard<'_, Demand> {
        self.demand.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// False: the stream is gone.
    pub(crate) async fn send(&self, kind: Kind) -> bool {
        let message = AgentMessage { kind: Some(kind) };
        self.outbound.send(message).await.is_ok()
    }

    /// The hello, which authenticates with the host key beside the certificate,
    /// and where the firewall policy in force came from.
    pub(crate) async fn handshake(&self) -> Result<(), String> {
        let settings = &self.agent.settings;
        let hello = Hello {
            agent_name: agent_name(settings),
            agent_version: format!("wafio-host-agent/{}", settings.version),
            hostname: settings.hostname.clone(),
            host_key: settings.host_key.clone(),
            features: FEATURES.iter().map(|feature| (*feature).into()).collect(),
            ..Hello::default()
        };
        let source = off_task(&self.agent.sink, |sink| sink.policy_source()).await;
        let mut source = source.unwrap_or_default();
        if source.is_empty() {
            source = DEFAULT_POLICY_SOURCE.into();
        }
        let source = CommandAck {
            command_id: POLICY_SOURCE_ID.into(),
            ok: true,
            error: String::from_utf8_lossy(&source).into_owned(),
            ..CommandAck::default()
        };
        if !(self.send(Kind::Hello(hello)).await && self.send(Kind::Ack(source)).await) {
            return Err("send hello: the stream is closed".into());
        }
        Ok(())
    }

    async fn serve(&self) -> Infallible {
        tokio::select! {
            never = self.fast_loop() => never,
            never = self.slow_loop() => never,
            never = self.heartbeat_loop() => never,
        }
    }

    /// Until the stream ends, or until `stop` and the last batch.
    async fn run(&self, opening: Opening, stop: &CancellationToken) -> Result<(), String> {
        self.handshake().await?;
        let mut receive = pin!(self.receive(opening));
        tokio::select! {
            ended = &mut receive => return ended,
            never = self.serve() => match never {},
            () = stop.cancelled() => {}
        }
        // Receipts keep coming in while the last batch goes out.
        tokio::select! {
            _ = &mut receive => {}
            () = self.finish() => {}
        }
        Ok(())
    }
}

pub(crate) fn agent_name(settings: &StreamSettings) -> String {
    if settings.agent_name.is_empty() {
        format!("{}@ebpf", settings.hostname)
    } else {
        settings.agent_name.clone()
    }
}

/// One connection from hello to its end.
async fn session(
    agent: &Agent,
    connection: Connection,
    welcome: oneshot::Sender<()>,
    stop: &CancellationToken,
) -> Result<(), String> {
    agent.link.state().compression = Compression::None;
    let mut session = Session::new(agent, connection.outbound);
    session.welcome = Mutex::new(Some(welcome));
    let ended = session.run(connection.inbound, stop).await;
    // The stream's filter ends with it.
    if stop.is_cancelled() {
        agent.filter_off_at_stop().await;
    } else {
        agent.set_filter(StreamFilter::Off).await;
    }
    let mut state = agent.link.state();
    state.connected = false;
    state.compression = Compression::None;
    ended
}

/// Dials again after every end of a stream, until `stop`.
pub(crate) async fn serve<D: Dial>(mut dialer: D, agent: Agent, stop: CancellationToken) {
    let mut backoff = Backoff::default();
    while !stop.is_cancelled() {
        let started = Instant::now();
        let connection = tokio::select! {
            connection = dialer.dial() => connection,
            () = stop.cancelled() => return,
        };
        let ended = match connection {
            Ok(connection) => {
                let (welcome, welcomed) = oneshot::channel();
                let proof = async {
                    if welcomed.await.is_ok() {
                        dialer.welcomed().await;
                    }
                };
                tokio::join!(session(&agent, connection, welcome, &stop), proof).0
            }
            Err(error) => Err(error),
        };
        if stop.is_cancelled() {
            return;
        }
        // The loops of a stream expire batches; between streams nothing else does.
        agent.retention(Retention::expire);
        let wait = backoff.wait(started.elapsed());
        let reason = ended
            .err()
            .unwrap_or_else(|| "closed by the control plane".into());
        tracing::warn!(
            "[ebpf-grpc] stream ended: {reason} (reconnect in ~{}s)",
            wait.as_secs()
        );
        tokio::select! {
            () = sleep(jitter(wait)) => {}
            () = stop.cancelled() => return,
        }
    }
}

/// Runs until `stop`, then sends the last batch and waits a few seconds for its receipt.
pub async fn run(
    settings: StreamSettings,
    source: Arc<dyn TelemetrySource>,
    sink: Arc<dyn BundleSink>,
    report: Arc<dyn HostReport>,
    link: Link,
    stop: CancellationToken,
) -> Result<(), SetupError> {
    let dialer = Dialer::new(&settings, sink.clone())?;
    let agent = Agent {
        settings,
        source,
        sink,
        report,
        link,
        filter_turn: Arc::default(),
    };
    serve(dialer, agent, stop).await;
    Ok(())
}

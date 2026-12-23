//! The rest of the agent, played by the tests.

use std::{
    collections::{BTreeMap, VecDeque},
    net::SocketAddr,
    path::PathBuf,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread::{self, ThreadId},
};

use serde_json::{Value, value::RawValue};
use tokio::sync::mpsc;
use wafio_host_model::{
    Refusal,
    trace::{Action, TraceEvent},
};
use wafio_host_proto::agent::v1::{AgentMessage, CommandAck, agent_message::Kind};
use wafio_host_trace_rules::{FilterState, ForwardReport, StreamFilter, Verdict};

use crate::{
    BatchCounts, BundleSink, FastBatch, HostReport, Link, SlowBatch, StreamSettings,
    TelemetrySource, TlsFiles, TraceRecord, dial::QUEUE, stream::Agent,
};

pub(super) fn lock<T>(value: &Mutex<T>) -> MutexGuard<'_, T> {
    value.lock().expect("no test panicked holding it")
}

pub(super) fn record(event: TraceEvent) -> TraceRecord {
    TraceRecord {
        event: Arc::new(event),
        class: Default::default(),
        container: None,
    }
}

pub(super) fn event(comm: &str) -> TraceEvent {
    TraceEvent {
        name: "execve",
        comm: comm.into(),
        action: Action::Monitor,
        ..TraceEvent::default()
    }
}

#[derive(Default)]
pub(super) struct Source {
    /// What the next fast batches carry, one entry each.
    pub queued: Mutex<VecDeque<FastBatch>>,
    /// The slow parts, by their wire names.
    pub slow: Mutex<Value>,
    pub filter: Arc<Mutex<StreamFilter>>,
    /// Rule hits of events held back before they were queued.
    pub held_hits: Mutex<BTreeMap<String, u64>>,
    pub suppressed: AtomicUsize,
    pub unstored: AtomicUsize,
    pub lost: Mutex<Vec<BatchCounts>>,
    pub released: AtomicBool,
    pub urgent: AtomicBool,
    pub full: AtomicBool,
    /// The `metrics` argument of every fast fill.
    pub fills: Mutex<Vec<bool>>,
    /// The filter in force at every fast fill.
    pub filled_under: Mutex<Vec<FilterState>>,
    /// The `snapshots` argument of every slow fill.
    pub slow_fills: Mutex<Vec<bool>>,
}

impl Source {
    pub(super) fn queue(&self, batch: FastBatch) {
        lock(&self.queued).push_back(batch);
    }

    pub(super) fn queue_events(&self, events: usize) {
        self.queue(FastBatch {
            trace_events: (0..events).map(|_| record(event("sh"))).collect(),
            ..FastBatch::default()
        });
    }

    /// Takes out what the filter in force holds back, as the trace pipeline does.
    fn forward(&self, events: &mut Vec<TraceRecord>) -> ForwardReport {
        let filter = lock(&self.filter).clone();
        let mut hits = std::mem::take(&mut *lock(&self.held_hits));
        if let StreamFilter::Active(rules) = &filter {
            events.retain(|record| {
                let verdict = rules.decide(&record.event, record.container.as_deref());
                let (counter, rule) = match verdict {
                    Verdict::Send => return true,
                    Verdict::Suppressed { rule_id } => (&self.suppressed, Some(rule_id)),
                    Verdict::NotStored { rule_id } => (&self.unstored, rule_id),
                };
                counter.fetch_add(1, Ordering::Relaxed);
                if let Some(rule) = rule {
                    *hits.entry(rule).or_default() += 1;
                }
                false
            });
        }
        ForwardReport {
            digest: filter.digest().to_owned(),
            rule_hits: hits,
        }
    }
}

fn raw(value: Option<&Value>) -> Option<Box<RawValue>> {
    let value = value.filter(|value| !value.is_null())?;
    Some(RawValue::from_string(value.to_string()).expect("JSON"))
}

impl TelemetrySource for Source {
    fn fill_fast(&self, batch: &mut FastBatch, limit: usize, metrics: bool) {
        lock(&self.fills).push(metrics);
        let filter = lock(&self.filter).state();
        lock(&self.filled_under).push(filter);
        if let Some(queued) = lock(&self.queued).pop_front() {
            assert!(queued.trace_events.len() <= limit);
            *batch = queued;
        }
        batch.forward = Some(self.forward(&mut batch.trace_events));
    }

    fn fill_slow(&self, batch: &mut SlowBatch, snapshots: bool) {
        lock(&self.slow_fills).push(snapshots);
        let slow = lock(&self.slow);
        batch.host_info = raw(slow.get("host_info"));
        batch.firewall_status = raw(slow.get("ebpf_status"));
        batch.trace_status = raw(slow.get("trace_status"));
        batch.trace_stats = raw(slow.get("trace_stats"));
        batch.connections = raw(slow.get("connections"));
        batch.bandwidth = raw(slow.get("bandwidth"));
        let lists = slow.get("rule_stats").and_then(Value::as_object);
        for (name, list) in lists.into_iter().flatten() {
            let name: &'static str = name.clone().leak();
            batch
                .rule_stats
                .extend(raw(Some(list)).map(|list| (name, list)));
        }
    }

    fn urgent(&self) -> bool {
        self.urgent.load(Ordering::Relaxed)
    }

    fn full_batch_waiting(&self) -> bool {
        self.full.load(Ordering::Relaxed)
    }

    fn note_lost(&self, counts: &BatchCounts) {
        lock(&self.lost).push(*counts);
    }

    fn release_outcome_hold(&self) {
        self.released.store(true, Ordering::Relaxed);
    }
}

#[derive(Default)]
pub(super) struct Sink {
    pub filter: Arc<Mutex<StreamFilter>>,
    /// The state of every filter the stream handed over.
    pub filters: Mutex<Vec<FilterState>>,
    /// Command id, generation and body of every bundle.
    pub applied: Mutex<Vec<(String, i64, Vec<u8>)>>,
    pub refusal: Mutex<Option<String>>,
    pub chains: AtomicUsize,
    pub policy: Mutex<Vec<u8>>,
    pub pins: Mutex<Vec<Vec<SocketAddr>>>,
    pub pinned: Mutex<Vec<SocketAddr>>,
    pub verified: Mutex<Vec<SocketAddr>>,
    /// The next filter is held inside the sink until this yields.
    pub held: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
}

impl BundleSink for Sink {
    fn apply(&self, command_id: &str, generation: i64, body: &[u8]) -> Result<(), Refusal> {
        lock(&self.applied).push((command_id.into(), generation, body.to_vec()));
        match lock(&self.refusal).clone() {
            Some(reason) => Err(Refusal::Bundle(reason)),
            None => Ok(()),
        }
    }

    fn kill_chains(&self, _body: &[u8]) {
        self.chains.fetch_add(1, Ordering::Relaxed);
    }

    fn forward_filter(&self, filter: StreamFilter) {
        let held = lock(&self.held).take();
        if let Some(held) = held {
            held.recv().expect("released");
        }
        lock(&self.filters).push(filter.state());
        *lock(&self.filter) = filter;
    }

    fn policy_source(&self) -> Vec<u8> {
        lock(&self.policy).clone()
    }

    fn pin_control_plane(&self, endpoints: &[SocketAddr]) -> Vec<SocketAddr> {
        lock(&self.pins).push(endpoints.to_vec());
        let mut pinned = lock(&self.pinned);
        if !endpoints.is_empty() {
            *pinned = endpoints.to_vec();
        }
        pinned.clone()
    }

    fn save_control_plane(&self, verified: &[SocketAddr]) -> Vec<SocketAddr> {
        let mut saved = lock(&self.verified);
        if !verified.is_empty() {
            *saved = verified.to_vec();
        }
        saved.clone()
    }
}

#[derive(Default)]
pub(super) struct Report {
    pub security_data: Vec<u8>,
    /// The thread of every call.
    pub threads: Arc<Mutex<Vec<ThreadId>>>,
}

impl HostReport for Report {
    fn host_info(&self) -> Vec<u8> {
        lock(&self.threads).push(thread::current().id());
        br#"{"hostname":"edge-1"}"#.to_vec()
    }

    fn security_data(&self) -> Vec<u8> {
        lock(&self.threads).push(thread::current().id());
        self.security_data.clone()
    }
}

pub(super) fn settings() -> StreamSettings {
    StreamSettings {
        server: "127.0.0.1:9090".into(),
        server_name: None,
        tls: TlsFiles {
            cert: PathBuf::new(),
            key: PathBuf::new(),
            ca: PathBuf::new(),
        },
        agent_name: "edge-1".into(),
        hostname: "edge-1.example".into(),
        host_key: "host-key".into(),
        version: "1.2.3",
    }
}

/// An agent whose filter goes from the sink to the source, as in the binary.
pub(super) fn parts() -> (Arc<Source>, Arc<Sink>) {
    let sink = Arc::new(Sink::default());
    let source = Arc::new(Source {
        filter: sink.filter.clone(),
        ..Source::default()
    });
    (source, sink)
}

pub(super) fn agent(source: &Arc<Source>, sink: &Arc<Sink>, report: Report) -> Agent {
    Agent {
        settings: settings(),
        source: source.clone(),
        sink: sink.clone(),
        report: Arc::new(report),
        link: Link::default(),
        filter_turn: Arc::default(),
    }
}

pub(super) fn channel() -> (mpsc::Sender<AgentMessage>, mpsc::Receiver<AgentMessage>) {
    mpsc::channel(QUEUE)
}

pub(super) fn ack(message: AgentMessage) -> CommandAck {
    match message.kind {
        Some(Kind::Ack(ack)) => ack,
        other => panic!("not an ack: {other:?}"),
    }
}

/// The batch an ack carries, inflated when it is gzip.
pub(super) fn body(ack: &CommandAck) -> Value {
    assert_eq!(ack.command_id, "ebpf:telemetry:v2");
    if ack.payload.is_empty() {
        return serde_json::from_str(&ack.error).expect("plain batch");
    }
    let size = super::units::declared_size(&ack.payload).expect("declared size");
    let body = super::units::inflate(&ack.payload, size).expect("member");
    serde_json::from_slice(&body).expect("gzip batch")
}

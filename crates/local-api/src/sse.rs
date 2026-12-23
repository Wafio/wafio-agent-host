//! `/api/ebpf/stream`: server-sent events with the channels a client asks for.

use std::{collections::BTreeSet, io::Write, sync::Arc, time::Duration};

use bytes::Bytes;
use http_body_util::{Either, Full};
use hyper::{
    Method, Response, StatusCode,
    header::{self, HeaderName, HeaderValue},
};
use serde::Serialize;
use serde_json::{Map, Value};
use tokio::{
    sync::{OwnedSemaphorePermit, mpsc},
    time::{Instant, MissedTickBehavior},
};
use wafio_host_trace::RecentQuery;

use crate::{
    firewall_reads::counted,
    request::Query,
    response::{Answer, Body, Frames, response},
    router::Api,
    sources::{HostFirewall, Tracer},
    trace_routes,
};

const TICK: Duration = Duration::from_secs(1);
/// Batches that wait for a slow client. One is enough: the cursor and its skipped count cover what arrives meanwhile.
const BACKLOG: usize = 1;
const FIREWALL_EVENTS: usize = 200;
const TRACE_EVENTS: usize = 500;
const TABLE_ROWS: usize = 200;
const LOG_ROWS: usize = 500;

/// In the order of their names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Channel {
    Bandwidth,
    Connections,
    Enforcement,
    Events,
    Metrics,
    Stats,
    Status,
    Trace,
}

impl Channel {
    const ALL: [Self; 8] = [
        Self::Bandwidth,
        Self::Connections,
        Self::Enforcement,
        Self::Events,
        Self::Metrics,
        Self::Stats,
        Self::Status,
        Self::Trace,
    ];

    /// As a client asks for it, and the event name of its frames.
    pub fn name(self) -> &'static str {
        match self {
            Self::Bandwidth => "bandwidth",
            Self::Connections => "connections",
            Self::Enforcement => "enforcement",
            Self::Events => "events",
            Self::Metrics => "metrics",
            Self::Stats => "stats",
            Self::Status => "status",
            Self::Trace => "trace",
        }
    }
}

/// The known names of a comma separated list, in any case.
pub(crate) fn parse_channels(list: &str) -> BTreeSet<Channel> {
    let named = list.split(',').filter_map(|name| {
        let name = name.trim();
        let mut all = Channel::ALL.into_iter();
        all.find(|channel| name.eq_ignore_ascii_case(channel.name()))
    });
    named.collect()
}

/// What a client that names no channel gets.
pub(crate) fn default_channels(firewall: bool, trace: bool) -> BTreeSet<Channel> {
    let offered = Channel::ALL.into_iter().filter(|channel| match channel {
        Channel::Metrics | Channel::Events | Channel::Connections | Channel::Bandwidth => firewall,
        Channel::Trace | Channel::Stats | Channel::Enforcement => trace,
        Channel::Status => true,
    });
    offered.collect()
}

pub(crate) fn respond<F: HostFirewall, T: Tracer>(
    api: Arc<Api<F, T>>,
    method: &Method,
    query: Query<'_>,
) -> Response<Body> {
    if *method == Method::OPTIONS {
        let empty = Either::Left(Full::default());
        let mut preflight = response(StatusCode::NO_CONTENT, empty);
        add_cors(&mut preflight);
        return preflight;
    }
    if *method != Method::GET {
        return Answer::empty(StatusCode::METHOD_NOT_ALLOWED).into_response();
    }
    let Ok(slot) = Arc::clone(&api.streams).try_acquire_owned() else {
        let status = StatusCode::SERVICE_UNAVAILABLE;
        return Answer::error(status, "too many event stream clients").into_response();
    };
    let mut channels = parse_channels(&query.get("channels"));
    if channels.is_empty() {
        channels = default_channels(api.firewall.is_some(), api.trace.is_some());
    }
    let (frames, body) = mpsc::channel(BACKLOG);
    tokio::spawn(run(api, channels, frames, slot));
    let mut stream = response(StatusCode::OK, Either::Right(Frames(body)));
    let headers = stream.headers_mut();
    for (name, value) in [
        (header::CONTENT_TYPE, "text/event-stream"),
        (header::CACHE_CONTROL, "no-cache, no-store, must-revalidate"),
        (header::CONNECTION, "keep-alive"),
        (HeaderName::from_static("x-accel-buffering"), "no"),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
    add_cors(&mut stream);
    stream
}

fn add_cors(response: &mut Response<Body>) {
    let headers = response.headers_mut();
    for (name, value) in [
        (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*"),
        (header::ACCESS_CONTROL_ALLOW_METHODS, "GET, OPTIONS"),
        (
            header::ACCESS_CONTROL_ALLOW_HEADERS,
            "Cache-Control, Last-Event-ID",
        ),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
}

/// Sends the snapshots, then a batch each tick, until the client leaves or the server stops.
async fn run<F: HostFirewall, T: Tracer>(
    api: Arc<Api<F, T>>,
    channels: BTreeSet<Channel>,
    frames: mpsc::Sender<Bytes>,
    _slot: OwnedSemaphorePermit,
) {
    let stop = api.stop.clone();
    // The reads take the dataplane lock and walk maps.
    let opened = tokio::task::spawn_blocking(move || Stream::open(api, channels));
    let Ok((mut stream, mut batch)) = opened.await else {
        return;
    };
    let mut tick = tokio::time::interval_at(Instant::now() + TICK, TICK);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        if !batch.is_empty() {
            tokio::select! {
                () = stop.cancelled() => return,
                sent = frames.send(batch) => if sent.is_err() { return },
            }
        }
        tokio::select! {
            () = stop.cancelled() => return,
            () = frames.closed() => return,
            _ = tick.tick() => {}
        }
        let next = tokio::task::spawn_blocking(move || {
            let batch = stream.tick();
            (stream, batch)
        });
        match next.await {
            Ok(next) => (stream, batch) = next,
            Err(_) => return,
        }
    }
}

/// The read position of one client in a recent ring.
#[derive(Debug, Default)]
pub(crate) struct Cursor {
    pub position: u64,
    /// Records the ring overwrote before this client read them.
    pub skipped: u64,
    warned: bool,
}

impl Cursor {
    pub fn at(position: u64) -> Self {
        Self {
            position,
            ..Self::default()
        }
    }

    /// Logs the first loss at once, so a client left open through a flood shows in the log while it runs.
    pub fn advance(&mut self, ring: &str, position: u64, skipped: u64) {
        self.position = position;
        self.skipped += skipped;
        if skipped > 0 && !self.warned {
            self.warned = true;
            tracing::warn!(
                "[ebpf] stream client fell behind: the {ring} ring overwrote {skipped} events before it read them"
            );
        }
    }
}

/// What one connection has been sent.
pub(crate) struct Stream<F, T> {
    api: Arc<Api<F, T>>,
    channels: BTreeSet<Channel>,
    /// Numbers the frames; a tick takes a number too.
    sequence: u64,
    /// Paces the channels that are not sent every tick. The frame numbers cannot: a steady flow of frames would keep
    /// them off a multiple for good.
    ticks: u64,
    events: Cursor,
    trace: Cursor,
    out: Vec<u8>,
}

impl<F: HostFirewall, T: Tracer> Stream<F, T> {
    /// Starts at the end of both rings and returns the snapshots. The event channels have none.
    pub fn open(api: Arc<Api<F, T>>, channels: BTreeSet<Channel>) -> (Self, Bytes) {
        let mut events = Cursor::default();
        if let Some(firewall) = &api.firewall
            && channels.contains(&Channel::Events)
        {
            events = Cursor::at(firewall.events(None, 1).last);
        }
        let mut trace = Cursor::default();
        if let Some(tracer) = &api.trace
            && channels.contains(&Channel::Trace)
        {
            let newest = RecentQuery {
                limit: 1,
                ..Default::default()
            };
            trace = Cursor::at(tracer.recent(&newest).last);
        }
        let mut stream = Self {
            api,
            channels,
            sequence: 0,
            ticks: 0,
            events,
            trace,
            out: Vec::new(),
        };
        stream.status();
        stream.metrics();
        stream.connections();
        stream.bandwidth();
        stream.stats();
        stream.enforcement();
        let batch = stream.take();
        (stream, batch)
    }

    /// The frames of the next second, ending in a heartbeat.
    pub fn tick(&mut self) -> Bytes {
        self.sequence += 1;
        self.ticks += 1;
        self.metrics();
        self.firewall_events();
        self.trace_events();
        self.enforcement();
        if self.ticks.is_multiple_of(3) {
            self.connections();
            self.bandwidth();
            self.stats();
        }
        if self.ticks.is_multiple_of(5) {
            self.status();
        }
        let _ = write!(self.out, ": hb {}\n\n", self.sequence);
        self.take()
    }

    fn take(&mut self) -> Bytes {
        std::mem::take(&mut self.out).into()
    }

    fn wants(&self, channel: Channel) -> bool {
        self.channels.contains(&channel)
    }

    fn frame(&mut self, channel: Channel, data: &impl Serialize) {
        self.sequence += 1;
        let data = match serde_json::to_vec(data) {
            Ok(data) => data,
            Err(error) => {
                tracing::error!("local API: write a {} frame: {error}", channel.name());
                return;
            }
        };
        let (name, id) = (channel.name(), self.sequence);
        // Writing to a `Vec` cannot fail.
        let _ = write!(self.out, "event: {name}\nid: {id}\ndata: ");
        self.out.extend_from_slice(&data);
        self.out.extend_from_slice(b"\n\n");
    }

    fn firewall(&self, channel: Channel) -> Option<&F> {
        self.api.firewall.as_ref().filter(|_| self.wants(channel))
    }

    fn tracer(&self, channel: Channel) -> Option<&T> {
        self.api.trace.as_ref().filter(|_| self.wants(channel))
    }

    fn status(&mut self) {
        if !self.wants(Channel::Status) {
            return;
        }
        let mut parts = Map::new();
        if let Some(firewall) = &self.api.firewall
            && let Ok(status) = serde_json::to_value(firewall.status())
        {
            parts.insert("ebpf".to_owned(), status);
        }
        if let Some(trace) = &self.api.trace
            && let Ok(status) = serde_json::to_value(trace_routes::status(trace))
        {
            parts.insert("trace".to_owned(), status);
        }
        self.frame(Channel::Status, &Value::Object(parts));
    }

    fn metrics(&mut self) {
        let read = self.firewall(Channel::Metrics).map(F::metrics);
        if let Some(Ok(metrics)) = read {
            self.frame(Channel::Metrics, &metrics);
        }
    }

    fn connections(&mut self) {
        let read = self
            .firewall(Channel::Connections)
            .map(|firewall| firewall.connections(TABLE_ROWS));
        if let Some(Ok(rows)) = read {
            self.frame(Channel::Connections, &counted("connections", &rows));
        }
    }

    fn bandwidth(&mut self) {
        let read = self
            .firewall(Channel::Bandwidth)
            .map(|firewall| firewall.bandwidth(TABLE_ROWS));
        if let Some(Ok(rows)) = read {
            self.frame(Channel::Bandwidth, &counted("entries", &rows));
        }
    }

    fn firewall_events(&mut self) {
        let position = self.events.position;
        let Some(page) = self
            .firewall(Channel::Events)
            .map(|firewall| firewall.events(Some(position), FIREWALL_EVENTS))
        else {
            return;
        };
        self.events
            .advance("firewall event", page.last, page.skipped);
        if !page.records.is_empty() {
            let records = trace_routes::borrowed(&page.records);
            self.frame(Channel::Events, &counted("events", &records));
        }
    }

    fn trace_events(&mut self) {
        let query = RecentQuery {
            after: Some(self.trace.position),
            limit: TRACE_EVENTS,
            ..Default::default()
        };
        let Some(page) = self
            .tracer(Channel::Trace)
            .map(|tracer| tracer.recent(&query))
        else {
            return;
        };
        self.trace.advance("trace event", page.last, page.skipped);
        if !page.records.is_empty() {
            self.frame(Channel::Trace, &trace_routes::borrowed(&page.records));
        }
    }

    fn stats(&mut self) {
        if let Some(stats) = self.tracer(Channel::Stats).map(T::stats) {
            self.frame(Channel::Stats, &stats);
        }
    }

    /// The enforcement channel comes with the tracer.
    fn enforcement(&mut self) {
        if self.tracer(Channel::Enforcement).is_none() {
            return;
        }
        let Some(enforcer) = &self.api.enforcer else {
            return;
        };
        let rows = enforcer.recent_log(LOG_ROWS);
        if !rows.is_empty() {
            self.frame(Channel::Enforcement, &rows);
        }
    }
}

impl<F, T> Drop for Stream<F, T> {
    fn drop(&mut self) {
        let (firewall, trace) = (self.events.skipped, self.trace.skipped);
        if firewall > 0 || trace > 0 {
            tracing::warn!(
                "[ebpf] stream client fell behind: {firewall} firewall and {trace} trace events were overwritten before it read them"
            );
        }
    }
}

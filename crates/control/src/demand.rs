//! What the control plane watches, and from that how often each part goes out.

use std::time::Duration;

use serde::Deserialize;
use serde_json::Value;
use tokio::time::Instant;

pub(crate) const SLOW_LIVE: Duration = Duration::from_secs(3);
pub(crate) const SNAPSHOTS_IDLE: Duration = Duration::from_secs(60);
pub(crate) const STATUS_IDLE: Duration = Duration::from_secs(30);
pub(crate) const METRICS_LIVE: Duration = Duration::from_secs(1);
pub(crate) const WINDOW_MAX: Duration = Duration::from_secs(600);
/// The slow loop ticks every 3 s; without this slack an idle status goes one tick late.
const TICK_SLACK: Duration = Duration::from_millis(1500);

#[derive(Default, Deserialize)]
struct Command {
    live_for_sec: Option<i64>,
    telemetry_gzip: Option<bool>,
    status_on_demand: Option<bool>,
    status_live_for_sec: Option<i64>,
}

/// One stream's demand. Until the control plane sends one, everything stays live.
#[derive(Debug, Default)]
pub(crate) struct Demand {
    on_demand: bool,
    status_on_demand: bool,
    gzip: bool,
    live_until: Option<Instant>,
    status_until: Option<Instant>,
    snapshots_sent: Option<Instant>,
    slow_sent: Option<Instant>,
}

impl Demand {
    /// Takes a `telemetry:demand` payload; a malformed one changes nothing. True: send the slow part now.
    pub(crate) fn command(&mut self, payload: &[u8], now: Instant) -> bool {
        let Some(command) = parse(payload) else {
            return false;
        };
        let was_live = self.live(now);
        let was_status_live = self.status_live(now);
        self.on_demand = true;
        self.gzip |= command.telemetry_gzip.unwrap_or(false);
        self.status_on_demand |= command.status_on_demand.unwrap_or(false);
        self.live_until = self.live_until.max(window(command.live_for_sec, now));
        self.status_until = self
            .status_until
            .max(window(command.status_live_for_sec, now));

        let stale = |sent: Option<Instant>| sent.is_none_or(|at| now - at >= SLOW_LIVE);
        (!was_live && self.live(now) && stale(self.snapshots_sent))
            || (!was_status_live && self.status_live(now) && stale(self.slow_sent))
    }

    pub(crate) fn gzip(&self) -> bool {
        self.gzip
    }

    fn live(&self, now: Instant) -> bool {
        self.on_demand && self.live_until.is_some_and(|until| now < until)
    }

    fn status_live(&self, now: Instant) -> bool {
        !self.status_on_demand
            || self.status_until.is_some_and(|until| now < until)
            || self.live(now)
    }

    /// Whether connections and bandwidth go with the next slow part.
    pub(crate) fn snapshots_due(&self, now: Instant) -> bool {
        !self.on_demand
            || self.live(now)
            || self
                .snapshots_sent
                .is_none_or(|at| now - at >= SNAPSHOTS_IDLE)
    }

    /// Whether a tick of the slow loop sends.
    pub(crate) fn slow_due(&self, now: Instant) -> bool {
        self.status_live(now)
            || self.snapshots_due(now)
            || self
                .slow_sent
                .is_none_or(|at| now - at >= STATUS_IDLE - TICK_SLACK)
    }

    pub(crate) fn metrics_interval(&self, now: Instant) -> Duration {
        if self.status_live(now) {
            METRICS_LIVE
        } else {
            STATUS_IDLE
        }
    }

    pub(crate) fn metrics_due(&self, now: Instant, last: Option<Instant>) -> bool {
        last.is_none_or(|at| now - at >= self.metrics_interval(now))
    }

    pub(crate) fn note_snapshots_sent(&mut self, now: Instant) {
        self.snapshots_sent = Some(now);
    }

    pub(crate) fn note_slow_sent(&mut self, now: Instant) {
        self.slow_sent = Some(now);
    }

    /// Whether the result of an applied bundle would otherwise wait for an idle status.
    pub(crate) fn kick_after_apply(&self) -> bool {
        self.status_on_demand
    }
}

/// `null` counts as an empty command, and `null` in a field as that field left out.
fn parse(payload: &[u8]) -> Option<Command> {
    match serde_json::from_slice(payload).ok()? {
        Value::Null => Some(Command::default()),
        object @ Value::Object(_) => serde_json::from_value(object).ok(),
        _ => None,
    }
}

fn window(seconds: Option<i64>, now: Instant) -> Option<Instant> {
    let seconds = u64::try_from(seconds.unwrap_or(0)).unwrap_or(0);
    Some(now + Duration::from_secs(seconds).min(WINDOW_MAX))
}

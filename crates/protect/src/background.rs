//! The refresh task and the watch of the trusted files.

use std::{future::pending, time::Duration};

use tokio::{
    io::{Interest, unix::AsyncFd},
    task::{JoinHandle, spawn_blocking},
    time::{Instant, MissedTickBehavior, interval_at, sleep_until},
};
use tokio_util::sync::{CancellationToken, DropGuard};
use tracing::warn;

use crate::{ProtectedSet, watch::Watch};

const REFRESH_EVERY: Duration = Duration::from_secs(5);
/// The least time between two refreshes that file changes start: each reads every trusted path, and whoever can
/// rename a file with a protected name in a watched directory starts one.
const CHANGE_GAP: Duration = Duration::from_secs(1);

pub struct Background {
    cancel: DropGuard,
    refresh: JoinHandle<()>,
}

impl Background {
    pub(crate) fn spawn(set: ProtectedSet) -> Self {
        let cancel = CancellationToken::new();
        let refresh = tokio::spawn(run(set, cancel.clone()));
        Self {
            cancel: cancel.drop_guard(),
            refresh,
        }
    }

    pub async fn stop(self) {
        drop(self.cancel);
        if let Err(error) = self.refresh.await {
            warn!("[trace] protected-process refresh task: {error}");
        }
    }
}

/// Spaces the refreshes of file changes; the last change of a burst is applied up to one gap late.
#[derive(Debug, Default)]
struct ChangeGate {
    last: Option<Instant>,
    due: Option<Instant>,
}

impl ChangeGate {
    /// `true` to refresh now; otherwise the refresh is due later, if it is not already.
    fn changed(&mut self, now: Instant) -> bool {
        if self.due.is_some() {
            return false;
        }
        self.due = self
            .last
            .map(|last| last + CHANGE_GAP)
            .filter(|&due| due > now);
        self.due.is_none()
    }

    fn refreshed(&mut self, now: Instant) {
        self.last = Some(now);
        self.due = None;
    }
}

#[derive(Clone, Copy)]
enum Refresh {
    Tick,
    Change,
}

async fn run(set: ProtectedSet, cancel: CancellationToken) {
    if !set.has_kernel_set() {
        return;
    }
    let mut watch = set.watch().and_then(register);
    let mut ticks = interval_at(Instant::now() + REFRESH_EVERY, REFRESH_EVERY);
    ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut gate = ChangeGate::default();
    loop {
        let due = gate.due;
        let kind = tokio::select! {
            () = cancel.cancelled() => return,
            _ = ticks.tick() => Refresh::Tick,
            () = changed(&mut watch) => {
                if !gate.changed(Instant::now()) {
                    continue;
                }
                Refresh::Change
            }
            () = sleep_until(due.unwrap_or_else(Instant::now)), if due.is_some() => Refresh::Change,
        };
        watch = refresh(&set, watch, kind).await;
        if let Refresh::Change = kind {
            gate.refreshed(Instant::now());
        }
    }
}

/// The deprecated call is the safe one: what makes it so for a type is one descriptor for its whole life, and a
/// [`Watch`] owns its descriptor and never replaces it.
fn register(watch: Watch) -> Option<AsyncFd<Watch>> {
    #[expect(deprecated, reason = "the replacement is unsafe")]
    let registered = AsyncFd::with_interest(watch, Interest::READABLE);
    registered.inspect_err(unavailable).ok()
}

/// The scans block, so they run off the async threads.
async fn refresh(
    set: &ProtectedSet,
    mut watch: Option<AsyncFd<Watch>>,
    kind: Refresh,
) -> Option<AsyncFd<Watch>> {
    let set = set.clone();
    let refreshed = spawn_blocking(move || {
        let held = watch.as_mut().map(AsyncFd::get_mut);
        match kind {
            Refresh::Tick => set.refresh_on_tick(held),
            Refresh::Change => set.refresh_on_change(held),
        }
        watch
    });
    refreshed
        .await
        .inspect_err(|error| warn!("[trace] protected-process refresh: {error}"))
        .ok()
        .flatten()
}

/// Waits for a change that matters. A watch that breaks is dropped; the ticks remain.
async fn changed(watch: &mut Option<AsyncFd<Watch>>) {
    let Some(events) = watch else {
        return pending().await;
    };
    let error = loop {
        let mut ready = match events.readable_mut().await {
            Ok(ready) => ready,
            Err(error) => break error,
        };
        match ready.get_inner_mut().drain() {
            Ok(true) => return,
            Ok(false) => ready.clear_ready(),
            Err(error) => break error,
        }
    };
    unavailable(&error);
    *watch = None;
}

pub(crate) fn unavailable(error: &std::io::Error) {
    warn!(
        "[trace] protected-process image watch unavailable: {error} (the image set refreshes every {} s)",
        REFRESH_EVERY.as_secs()
    );
}

#[cfg(test)]
mod tests;

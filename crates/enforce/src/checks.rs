//! Runs a check that may wait for a process or for a file system beside its caller, which waits for it only shortly.

use std::collections::BTreeMap;
use std::sync::mpsc::{SendError, sync_channel};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::enforcer::lock;

/// Far above what a check takes.
const WAIT: Duration = Duration::from_millis(50);
/// After a check outlasted [`WAIT`], so that one after the other cannot hold up the events.
const STALLED_WAIT: Duration = Duration::from_millis(2);
const STALL_MEMORY: Duration = Duration::from_secs(1);
const MAX_RUNNING: usize = 64;
/// One for each thread that reads events.
const MAX_RUNNING_PER_KEY: usize = 2;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Checked<T> {
    Done(T),
    /// It still runs; its result goes to `late`.
    Pending,
    /// It did not start: too many have not answered.
    Refused,
}

#[derive(Clone, Default)]
pub(crate) struct Checks {
    running: Arc<Mutex<Running>>,
}

#[derive(Default)]
struct Running {
    by_key: BTreeMap<u32, usize>,
    total: usize,
    /// When a check last outlasted its wait.
    stalled: Option<Instant>,
}

/// Counts a check until it has run.
struct Place {
    checks: Checks,
    key: u32,
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut running = lock(&self.checks.running);
        running.total -= 1;
        if let Some(count) = running.by_key.get_mut(&self.key) {
            *count -= 1;
            if *count == 0 {
                running.by_key.remove(&self.key);
            }
        }
    }
}

impl Checks {
    /// `key` is what the check may wait for: a process id, or 0 for the configured paths. A result that comes after
    /// the wait goes to `late`, on the thread of the check.
    pub(crate) fn run<T: Send + 'static>(
        &self,
        key: u32,
        check: impl FnOnce() -> T + Send + 'static,
        late: impl FnOnce(T) + Send + 'static,
    ) -> Checked<T> {
        let Some((place, wait)) = self.enter(key) else {
            return Checked::Refused;
        };
        // Without a buffer a result is either received or handed back.
        let (answer, asked) = sync_channel(0);
        let spawned = thread::Builder::new()
            .name("trace-check".into())
            .spawn(move || {
                let result = check();
                drop(place);
                if let Err(SendError(result)) = answer.send(result) {
                    late(result);
                }
            });
        if spawned.is_err() {
            return Checked::Refused;
        }
        if let Ok(result) = asked.recv_timeout(wait) {
            return Checked::Done(result);
        }
        lock(&self.running).stalled = Some(Instant::now());
        Checked::Pending
    }

    fn enter(&self, key: u32) -> Option<(Place, Duration)> {
        let mut running = lock(&self.running);
        let of_key = running.by_key.get(&key).copied().unwrap_or_default();
        if running.total >= MAX_RUNNING || of_key >= MAX_RUNNING_PER_KEY {
            return None;
        }
        running.total += 1;
        running.by_key.insert(key, of_key + 1);
        let stalled = running
            .stalled
            .is_some_and(|since| since.elapsed() < STALL_MEMORY);
        let place = Place {
            checks: self.clone(),
            key,
        };
        Some((place, if stalled { STALLED_WAIT } else { WAIT }))
    }
}

#[cfg(test)]
mod tests;

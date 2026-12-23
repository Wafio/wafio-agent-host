//! The open connections. Past the cap the oldest one that never showed the token makes room, so that no local process
//! can keep the holders of the token out.

use std::{
    future::Future,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use tokio::task::AbortHandle;
use tokio_util::task::TaskTracker;

/// Open connections at most, the event streams among them.
pub(crate) const MAX_CONNECTIONS: usize = 1024;

/// Set once a request of the connection carried the full token.
#[derive(Clone, Default)]
pub(crate) struct Trust(Arc<AtomicBool>);

impl Trust {
    pub fn grant(&self) {
        self.0.store(true, Ordering::Relaxed);
    }

    fn granted(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }
}

pub(crate) struct Connections {
    cap: usize,
    /// Oldest first.
    open: Vec<(Trust, AbortHandle)>,
    tasks: TaskTracker,
}

impl Connections {
    pub fn new(cap: usize) -> Self {
        Self {
            cap,
            open: Vec::new(),
            tasks: TaskTracker::new(),
        }
    }

    /// Spawns what `serve` makes. At the cap with every connection trusted, `serve` is dropped, its socket with it.
    pub fn open<F>(&mut self, serve: impl FnOnce(Trust) -> F)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        if self.open.len() >= self.cap {
            self.open.retain(|(_, task)| !task.is_finished());
        }
        if self.open.len() >= self.cap {
            let Some(oldest) = self.open.iter().position(|(trust, _)| !trust.granted()) else {
                return;
            };
            self.open.remove(oldest).1.abort();
        }
        let trust = Trust::default();
        let task = self.tasks.spawn(serve(trust.clone()));
        self.open.push((trust, task.abort_handle()));
    }

    /// Waits for the connections to end, at most for `within`.
    pub async fn drain(self, within: Duration) {
        self.tasks.close();
        let _ = tokio::time::timeout(within, self.tasks.wait()).await;
    }
}

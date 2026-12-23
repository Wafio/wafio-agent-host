//! The log of refused changes. Any local process makes them, as fast as it likes.

use std::{
    net::SocketAddr,
    sync::{Mutex, PoisonError},
    time::Duration,
};

use hyper::Method;
use tokio::time::Instant;

const PAUSE: Duration = Duration::from_secs(1);

/// When the last line was written, and the refusals since. shortcut: the count of a burst shows with the next refusal
/// after it; a timer would report it sooner.
#[derive(Default)]
pub(crate) struct Refusals(Mutex<Option<(Instant, u64)>>);

impl Refusals {
    /// Writes one line at most each second.
    pub fn note(&self, method: &Method, path: &str, peer: SocketAddr) {
        let Some(refused) = self.count() else {
            return;
        };
        let line = format!(
            "local API: refused {method} {path:?} from {peer}: missing or invalid token"
        );
        match refused {
            1 => tracing::warn!("{line}"),
            refused => tracing::warn!("{line} ({refused} refusals since the last line)"),
        }
    }

    /// Counts one refusal. `Some` when a line is due, with the refusals it stands for.
    pub fn count(&self) -> Option<u64> {
        let mut last = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        match &mut *last {
            Some((written, unlogged)) if now.duration_since(*written) < PAUSE => {
                *unlogged += 1;
                None
            }
            state => {
                let refused = state.map_or(0, |(_, unlogged)| unlogged) + 1;
                *state = Some((now, 0));
                Some(refused)
            }
        }
    }
}

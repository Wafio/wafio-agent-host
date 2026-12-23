//! The wait before the next stream: doubled for each one that ended soon, spread by a fifth.

use std::time::Duration;

use ring::rand::{SecureRandom, SystemRandom};

pub(crate) const FIRST: Duration = Duration::from_secs(1);
pub(crate) const MAX: Duration = Duration::from_secs(30);
/// A stream that lived this long starts over at the shortest wait.
pub(crate) const HEALTHY: Duration = Duration::from_secs(60);
pub(crate) const JITTER: f64 = 0.2;

#[derive(Debug, Default)]
pub(crate) struct Backoff {
    last: Option<Duration>,
}

impl Backoff {
    /// The wait after a stream that lived `lived`, before jitter.
    pub(crate) fn wait(&mut self, lived: Duration) -> Duration {
        let wait = match self.last {
            Some(last) if lived < HEALTHY => (last * 2).min(MAX),
            _ => FIRST,
        };
        self.last = Some(wait);
        wait
    }
}

/// A factor in [0.8, 1.2), so agents that lost the control plane together do not return together.
pub(crate) fn jitter(wait: Duration) -> Duration {
    let mut bytes = [0; 4];
    // Without random bytes the factor is its lowest; the wait stays bounded.
    let _ = SystemRandom::new().fill(&mut bytes);
    let unit = f64::from(u32::from_le_bytes(bytes)) / (f64::from(u32::MAX) + 1.0);
    wait.mul_f64(1.0 - JITTER + 2.0 * JITTER * unit)
}

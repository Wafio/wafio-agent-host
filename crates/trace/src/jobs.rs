//! The periodic work beside the ring threads: results of deferred kills, loss reports and map usage.

use std::{
    sync::mpsc::{Receiver, RecvTimeoutError},
    time::{Duration, Instant, SystemTime},
};

use crate::pipeline::Pipeline;

/// How often the results of kills are collected.
const TICK: Duration = Duration::from_millis(50);
pub(crate) const LOSS_CHECK: Duration = Duration::from_secs(10);
const MAP_SAMPLE: Duration = Duration::from_secs(30);

#[cfg(test)]
mod tests;

/// Returns when `stop` gets a message or its sender drops. The binary looks for loss every [`LOSS_CHECK`].
pub(crate) fn run(pipeline: &Pipeline, id_prefix: &str, stop: &Receiver<()>, loss_check: Duration) {
    let mut watch = pipeline.watch();
    let mut outcomes = Vec::new();
    let started = Instant::now();
    let (mut check_at, mut sample_at) = (started + loss_check, started + MAP_SAMPLE);
    while stop.recv_timeout(TICK) == Err(RecvTimeoutError::Timeout) {
        pipeline.collect_outcomes(&mut outcomes);
        let now = Instant::now();
        if now >= sample_at {
            pipeline.sample_maps(SystemTime::now().into());
            sample_at = now + MAP_SAMPLE;
        }
        if now >= check_at {
            pipeline.check_losses(&mut watch, id_prefix, SystemTime::now().into());
            check_at = now + loss_check;
        }
    }
}

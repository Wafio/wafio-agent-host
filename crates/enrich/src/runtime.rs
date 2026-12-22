//! Keeps the containers current: subscribes to the runtime's events, lists its containers, and starts over when the
//! runtime restarts or stops answering.

use std::{
    path::{Path, PathBuf},
    time::Duration,
};

use tokio::time::{Instant, MissedTickBehavior, interval_at, sleep};

use crate::{
    containers::Shared,
    docker::{self, Event},
    error::Error,
};

/// A full list this often repairs what the events missed.
const RECONCILE_INTERVAL: Duration = Duration::from_secs(30);
const MIN_BACKOFF: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(30);

/// Uses the first socket that answers. Returns only when there is no socket.
pub(crate) async fn follow(shared: &Shared, sockets: &[PathBuf]) {
    if sockets.is_empty() {
        return;
    }
    let mut backoff = MIN_BACKOFF;
    loop {
        for socket in sockets {
            let started = Instant::now();
            match session(shared, socket).await {
                Ok(()) => {
                    // A stream that ends at once, again and again, keeps backing off.
                    if started.elapsed() >= MAX_BACKOFF {
                        backoff = MIN_BACKOFF;
                    }
                    break;
                }
                Err(error) => {
                    let socket = socket.display();
                    tracing::debug!(%socket, %error, "no containers from the runtime");
                }
            }
        }
        sleep(backoff).await;
        backoff = (backoff * 2).min(MAX_BACKOFF);
    }
}

/// One subscription with the lists beside it. An error means the socket gave no first list; the containers known
/// before stay, since a cgroup id is not used again.
async fn session(shared: &Shared, socket: &Path) -> Result<(), Error> {
    // Before the list, so that a container started in between is not missed.
    let events = docker::subscribe(socket).await;
    shared.replace(docker::list(socket).await?);
    let Ok(mut events) = events else {
        return Ok(());
    };
    let mut tick = interval_at(Instant::now() + RECONCILE_INTERVAL, RECONCILE_INTERVAL);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        // One at a time: a list taken while an event is applied could undo it.
        tokio::select! {
            event = events.next() => match event {
                Ok(Some(event)) => apply(shared, socket, &event).await,
                Ok(None) | Err(_) => return Ok(()),
            },
            _ = tick.tick() => match docker::list(socket).await {
                Ok(listed) => shared.replace(listed),
                Err(_) => return Ok(()),
            },
        }
    }
}

async fn apply(shared: &Shared, socket: &Path, event: &Event) {
    match event.action.as_str() {
        "start" | "restart" | "rename" => {
            // Gone already, or no answer: the next list settles it.
            if let Ok(description) = docker::inspect(socket, &event.actor.id).await {
                shared.add(description);
            }
        }
        "die" | "destroy" | "stop" => shared.write().remove(&event.actor.id),
        _ => {}
    }
}

#[cfg(test)]
mod tests;

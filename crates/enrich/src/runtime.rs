//! Keeps the containers current: subscribes to the runtime's events, lists its containers, and starts over when the
//! runtime restarts or stops answering.

use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use tokio::time::{Instant, MissedTickBehavior, interval_at, sleep};

use crate::{
    containers::Shared,
    docker::{self, Event, Events},
    error::Error,
};

/// A full list this often repairs what the events missed.
const RECONCILE_INTERVAL: Duration = Duration::from_secs(30);
const MIN_BACKOFF: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(30);

/// Uses the first socket that answers. Returns only when there is no socket.
pub(crate) async fn follow(shared: &Arc<Shared>, sockets: &[PathBuf]) {
    if sockets.is_empty() {
        shared.write().set_no_runtime();
        return;
    }
    let mut backoff = MIN_BACKOFF;
    let mut first_round = true;
    loop {
        let mut answered = false;
        for (position, socket) in sockets.iter().enumerate() {
            let started = Instant::now();
            match session(shared, socket, &sockets[..position]).await {
                Ok(()) => {
                    answered = true;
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
        if std::mem::take(&mut first_round) && !answered {
            shared.write().set_no_runtime();
        }
        sleep(backoff).await;
        backoff = (backoff * 2).min(MAX_BACKOFF);
    }
}

/// One subscription with the lists beside it, until the stream ends or a socket of `earlier` answers. An error means the
/// socket gave no first list; the containers known before stay, since a cgroup id is not used again.
async fn session(shared: &Arc<Shared>, socket: &Path, earlier: &[PathBuf]) -> Result<(), Error> {
    // Before the list, so that a container started in between is not missed.
    let events = docker::subscribe(socket).await;
    let listed = docker::list(socket).await?;
    shared.off_worker(move |s| s.replace(listed)).await;
    let Ok(events) = events else {
        return Ok(());
    };
    tokio::select! {
        () = keep_current(shared, socket, events) => {}
        () = one_answers(earlier) => {}
    }
    Ok(())
}

/// Applies the events and lists again from time to time, until the runtime stops answering.
async fn keep_current(shared: &Arc<Shared>, socket: &Path, mut events: Events) {
    let mut tick = interval_at(Instant::now() + RECONCILE_INTERVAL, RECONCILE_INTERVAL);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        // One at a time: a list taken while an event is applied could undo it.
        tokio::select! {
            event = events.next() => match event {
                Ok(Some(event)) => apply(shared, socket, &event).await,
                Ok(None) | Err(_) => return,
            },
            _ = tick.tick() => match docker::list(socket).await {
                Ok(listed) => {
                    shared.off_worker(move |s| s.replace(listed)).await;
                }
                Err(_) => return,
            },
        }
    }
}

/// Returns when one of `sockets` gives a list: a runtime ahead of the one in use takes over, such as a Docker that
/// started after the agent did.
async fn one_answers(sockets: &[PathBuf]) {
    loop {
        sleep(RECONCILE_INTERVAL).await;
        for socket in sockets {
            if docker::list(socket).await.is_ok() {
                return;
            }
        }
    }
}

async fn apply(shared: &Arc<Shared>, socket: &Path, event: &Event) {
    match event.action.as_str() {
        "start" | "restart" | "rename" => {
            // Gone already, or no answer: the next list settles it.
            if let Ok(description) = docker::inspect(socket, &event.actor.id).await {
                shared.off_worker(move |s| s.add(description)).await;
            }
        }
        "die" | "destroy" | "stop" => shared.write().remove(&event.actor.id),
        _ => {}
    }
}

#[cfg(test)]
mod tests;

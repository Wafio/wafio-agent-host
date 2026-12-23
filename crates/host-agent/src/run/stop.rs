//! Stops the parts in reverse, each within a limit, so that one that hangs does not keep the others up.

use std::time::Duration;

use tokio::{
    join,
    task::{JoinHandle, spawn_blocking},
    time::timeout,
};

use super::{part::Work, start::Running};

/// The last batch has three seconds for its receipt.
const CONTROL: Duration = Duration::from_secs(4);
/// Open requests of the local API may end; it gives them five seconds itself.
const LOCAL_API: Duration = Duration::from_secs(6);
const PART: Duration = Duration::from_secs(10);

/// Call after the cancel, which the control stream and the local API wait for. The stream sends its last batch while
/// tracing still runs.
pub(super) async fn stop(running: Running) {
    join!(
        end("the control stream", running.control, CONTROL),
        end("the local API", running.local_api, LOCAL_API),
    );
    detach("trace", running.tracing, PART).await;
    detach("eBPF", running.firewall, PART).await;
}

async fn end<T>(name: &str, task: Option<JoinHandle<T>>, limit: Duration) {
    if let Some(task) = task
        && timeout(limit, task).await.is_err()
    {
        tracing::warn!("{name} did not end within {limit:?}; stopping without it");
    }
}

/// The programs of a part that does not stop in time go with the process. Only TC filters on a kernel without TCX stay,
/// and the next start removes them.
async fn detach(name: &str, work: Option<Box<dyn Work>>, limit: Duration) {
    let Some(work) = work else { return };
    match timeout(limit, spawn_blocking(move || work.stop())).await {
        Ok(Ok(Ok(()))) => {}
        Ok(Ok(Err(error))) => tracing::error!("{name} stop error: {error:#}"),
        Ok(Err(error)) => tracing::error!("{name} stop error: {error}"),
        Err(_) => tracing::error!(
            "{name} stop error: not done within {limit:?}; the exit detaches what is left"
        ),
    }
}

#[cfg(test)]
mod tests;

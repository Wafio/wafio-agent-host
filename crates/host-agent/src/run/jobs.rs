//! What runs beside the parts until the stop.

use std::{future::pending, io, sync::Arc, time::Duration};

use tokio::{
    signal::unix::{SignalKind, signal},
    task::{JoinHandle, spawn_blocking},
    time::interval,
};
use tokio_util::sync::CancellationToken;
use wafio_host_bundle::Bundles;
use wafio_host_control::{self as control, HostInfo, Link, StreamSettings};
use wafio_host_enrich::{Containers, SocketList};

use super::part::Work;
use crate::adapters::{Commands, DataFiles, Parts, Reports};

const READER_CHECK: Duration = Duration::from_secs(1);

/// The first SIGINT or SIGTERM cancels `stop`. Those after it change nothing: the stop goes on.
pub(super) fn stop_on_signal(stop: CancellationToken) -> io::Result<()> {
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    tokio::spawn(async move {
        tokio::select! {
            _ = interrupt.recv() => {}
            _ = terminate.recv() => {}
        }
        stop.cancel();
    });
    Ok(())
}

/// Keeps the list of containers current until `stop`.
pub(super) fn follow_containers(sockets: SocketList, stop: CancellationToken) -> Containers {
    let (containers, follow) = Containers::start(sockets);
    tokio::spawn(async move { stop.run_until_cancelled(follow).await });
    containers
}

/// The stream to the control plane. It ends a few seconds after `stop` at the latest.
pub(super) async fn control(
    settings: StreamSettings,
    parts: &Parts,
    bundles: Bundles,
    data: DataFiles,
    link: Link,
    stop: &CancellationToken,
) -> Option<JoinHandle<()>> {
    let version = settings.version;
    let host = match spawn_blocking(move || HostInfo::collect(version)).await {
        Ok(host) => host,
        Err(error) => {
            tracing::error!("WARNING: eBPF gRPC stream init failed: {error}");
            return None;
        }
    };
    let reports = Arc::new(Reports {
        parts: parts.clone(),
        host,
        data,
    });
    let commands = Arc::new(Commands {
        bundles,
        tracing: parts.tracing.as_ref().map(|part| part.runtime.clone()),
    });
    tracing::info!("eBPF gRPC stream started \u{2192} {}", settings.server);
    let stop = stop.clone();
    Some(tokio::spawn(async move {
        let ran = control::run(settings, reports.clone(), commands, reports, link, stop).await;
        if let Err(error) = ran {
            tracing::error!("WARNING: eBPF gRPC stream init failed: {error}");
        }
    }))
}

/// Returns when a thread of the part has ended by itself.
pub(super) async fn failure(part: Option<&mut (dyn Work + 'static)>) {
    let Some(part) = part else {
        return pending().await;
    };
    let mut checks = interval(READER_CHECK);
    loop {
        checks.tick().await;
        if part.failed() {
            return;
        }
    }
}

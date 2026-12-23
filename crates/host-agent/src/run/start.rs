//! The order in which the parts start. One that cannot start is logged and left out, and the rest goes on without it.

use std::{future::Future, net::SocketAddr, pin::Pin, sync::Arc};

use tokio::task::{JoinHandle, spawn_blocking};
use tokio_util::sync::CancellationToken;
use wafio_host_bundle::{Bundles, LastGood, LastGoodPaths};
use wafio_host_control::{Link, StreamSettings};
use wafio_host_firewall::Firewall;
use wafio_host_local_api::ServeError;

use super::{
    jobs,
    local_api::{self, Bound},
    part::{Started, Starter, Work},
};
use crate::adapters::{DataFiles, Parts, Tracing};

/// The addresses of the control plane, for the restore of the saved policy. Empty without one.
pub(super) type Lookup = Pin<Box<dyn Future<Output = Vec<SocketAddr>> + Send>>;

/// What this run was asked to do. A part that was not asked for is `None`.
pub(super) struct Launch {
    pub firewall: Option<Starter<Firewall>>,
    pub tracing: Option<Starter<Tracing>>,
    pub last_good: LastGoodPaths,
    pub control: Option<StreamSettings>,
    pub control_plane: Lookup,
    pub data: DataFiles,
    pub link: Link,
    pub local_api: Option<Bound>,
}

/// What a stop has to end.
pub(super) struct Running {
    pub firewall: Option<Box<dyn Work>>,
    pub tracing: Option<Box<dyn Work>>,
    pub control: Option<JoinHandle<()>>,
    pub local_api: Option<JoinHandle<Result<(), ServeError>>>,
}

pub(super) async fn start(launch: Launch, stop: &CancellationToken) -> Running {
    let mut parts = Parts::default();
    // Beside the loads: the host is open from the attach of the firewall until the saved policy is back.
    let lookup = launch.firewall.is_some();
    let lookup = lookup.then(|| tokio::spawn(launch.control_plane));
    let firewall = match begin(launch.firewall).await {
        Ok(started) => keep(started, &mut parts.firewall),
        Err(error) => {
            tracing::error!("eBPF start failed: {error} (continuing without kernel firewall)");
            parts.firewall_failure = Some(format!("the kernel firewall did not start: {error}"));
            None
        }
    };
    let tracing = match begin(launch.tracing).await {
        Ok(started) => keep(started, &mut parts.tracing),
        Err(error) => {
            tracing::error!("trace start failed: {error} (continuing without runtime tracing)");
            None
        }
    };
    let bundles = bundles(&parts, launch.last_good);
    // Before the control plane is there, and also when it never is.
    if let Some(lookup) = lookup
        && parts.firewall.is_some()
    {
        restore(&bundles, lookup).await;
    }
    let control = match launch.control {
        Some(settings) => {
            let (data, link) = (launch.data, launch.link);
            jobs::control(settings, &parts, bundles, data, link, stop).await
        }
        None => None,
    };
    let local_api = match launch.local_api {
        Some(api) => local_api::serve(api, &parts, stop.clone()).await,
        None => {
            tracing::info!(
                "local API: off (--listen is empty); the control plane is the only control path"
            );
            None
        }
    };
    Running {
        firewall,
        tracing,
        control,
        local_api,
    }
}

/// `Ok(None)` for a part that was not asked for.
async fn begin<T: Send + 'static>(
    starter: Option<Starter<T>>,
) -> anyhow::Result<Option<Started<T>>> {
    match starter {
        Some(starter) => Ok(Some(spawn_blocking(starter).await??)),
        None => Ok(None),
    }
}

fn keep<T>(started: Option<Started<T>>, part: &mut Option<T>) -> Option<Box<dyn Work>> {
    let started = started?;
    *part = Some(started.part);
    Some(started.work)
}

fn bundles(parts: &Parts, last_good: LastGoodPaths) -> Bundles {
    let targets = Arc::new(parts.clone());
    let last_good = LastGood::new(last_good);
    Bundles::new(targets.clone(), targets.clone(), targets, last_good)
}

/// Puts the policy of the run before in force. The log says how that went.
async fn restore(bundles: &Bundles, lookup: JoinHandle<Vec<SocketAddr>>) {
    // A lookup that panicked leaves the addresses the policy was saved with.
    let control_plane = lookup.await.unwrap_or_default();
    let bundles = bundles.clone();
    let restored = spawn_blocking(move || bundles.restore_last_good(&control_plane)).await;
    if let Err(error) = restored {
        tracing::error!("[ebpf-grpc] last good firewall policy not restored: {error}");
    }
}

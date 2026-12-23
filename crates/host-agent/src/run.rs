//! One run of the agent: starts the parts in order, waits for a reason to stop, and stops them in reverse.

mod firewall;
mod host;
mod jobs;
mod local_api;
mod part;
mod start;
mod stop;
#[cfg(test)]
mod tests;
mod tracer;

use std::{future::pending, time::Instant};

use anyhow::anyhow;
use tokio::runtime;
use tokio_util::sync::CancellationToken;
use wafio_host_control::{Link, control_plane_endpoints};

use crate::{adapters::DataFiles, metrics, settings::Settings};
use firewall::FirewallPlan;
use local_api::Bound;
use part::Starter;
use start::{Launch, Running};
use tracer::TracingPlan;

/// The stop of the firewall holds one of them while it waits for jobs that need another, and a walk may hang on a dead
/// mount. They end when idle.
const BLOCKING_THREADS: usize = 4;

/// Runs the agent until it is asked to stop.
pub(crate) fn run(settings: Settings) -> anyhow::Result<()> {
    let runtime = runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(BLOCKING_THREADS)
        .enable_all()
        .build()?;
    let ended = runtime.block_on(agent(settings));
    // A blocking call that hangs must not hold the exit.
    runtime.shutdown_background();
    ended
}

/// What can refuse to start comes before the first load: the listeners and the sizes of the maps.
async fn agent(mut settings: Settings) -> anyhow::Result<()> {
    let started = Instant::now();
    let stop = CancellationToken::new();
    jobs::stop_on_signal(stop.clone())?;
    host::raise_memlock_limit();
    host::raise_file_limit();
    let link = Link::default();
    if let Some(address) = &settings.metrics_address {
        let listener = metrics::listen(address).await?;
        let address = listener.local_addr()?;
        tracing::info!("[wafio-host-agent] metrics listening on {address}/metrics");
        let metrics = metrics::serve(listener, link.clone(), started, stop.clone());
        tokio::spawn(metrics);
    }
    let local_api = match settings.local_api.take() {
        Some(local_api) => Some(local_api::bind(local_api).await?),
        None => None,
    };
    let launch = launch(settings, link, local_api, &stop)?;
    run_parts(launch, stop).await
}

fn launch(
    settings: Settings,
    link: Link,
    local_api: Option<Bound>,
    stop: &CancellationToken,
) -> anyhow::Result<Launch> {
    let sizes = host::map_sizes(settings.map_scale)?;
    let pin_dir = host::pin_dir(settings.pin_dir);
    let firewall = FirewallPlan {
        xdp_object: settings.xdp_object,
        tc_object: settings.tc_object,
        settings: wafio_host_firewall::Settings {
            interface: settings.interface,
            xdp_mode: settings.xdp_mode,
            pin_dir: pin_dir.clone(),
            sizes: sizes.clone(),
            control_plane_port: settings.control_plane_port,
        },
        country_database: settings.geoip_db,
    };
    let tracing = settings.trace.then(|| {
        let follow = stop.child_token();
        let plan = TracingPlan {
            object: settings.trace_object,
            deny: settings.lsm_deny,
            protect: settings.protect,
            sizes,
            pin_dir,
            containers: jobs::follow_containers(settings.containers, follow.clone()),
            following: follow.drop_guard(),
        };
        Box::new(move || tracer::start(plan)) as Starter<_>
    });
    let server = settings
        .control
        .as_ref()
        .map(|control| control.server.clone());
    let control_plane = Box::pin(async move {
        match server {
            Some(server) => control_plane_endpoints(&server).await,
            None => Vec::new(),
        }
    });
    Ok(Launch {
        firewall: settings
            .firewall
            .then(|| Box::new(move || firewall::start(firewall)) as Starter<_>),
        tracing,
        last_good: settings.firewall_state,
        control: settings.control,
        control_plane,
        data: DataFiles {
            dir: settings.security_data_dir,
            configured: settings.component_paths,
        },
        link,
        local_api,
    })
}

/// Until `stop` is cancelled, the local API fails or an event reader ends. The parts are stopped either way.
async fn run_parts(launch: Launch, stop: CancellationToken) -> anyhow::Result<()> {
    let mut running = start::start(launch, &stop).await;
    let ended = until_stopped(&mut running, &stop).await;
    stop.cancel();
    stop::stop(running).await;
    ended
}

/// An error ends the process with a failure, so that systemd starts it again.
async fn until_stopped(running: &mut Running, stop: &CancellationToken) -> anyhow::Result<()> {
    let local_api = async {
        match &mut running.local_api {
            Some(serving) => serving.await,
            None => pending().await,
        }
    };
    let served = tokio::select! {
        biased;
        () = stop.cancelled() => return Ok(()),
        served = local_api => served,
        () = jobs::failure(running.tracing.as_deref_mut()) => {
            return Err(anyhow!("an event reader ended by itself; a new start brings runtime tracing back"));
        }
    };
    // Polled to its end, so the stop must not wait for it again.
    running.local_api = None;
    Ok(served??)
}

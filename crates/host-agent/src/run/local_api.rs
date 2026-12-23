//! The listener of the local API and its tokens.

use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
};

use anyhow::Context as _;
use tokio::{
    net::TcpListener,
    task::{JoinHandle, spawn_blocking},
};
use tokio_util::sync::CancellationToken;
use wafio_host_local_api::{LocalToken, ServeError, Services, TokenError};

use crate::{adapters::Parts, settings::LocalApi};

/// The listener, and what to serve on it.
pub(super) struct Bound {
    listener: TcpListener,
    settings: LocalApi,
}

#[cfg(test)]
impl Bound {
    pub fn address(&self) -> SocketAddr {
        self.listener.local_addr().unwrap()
    }
}

/// Call before anything is loaded: a second agent on the host fails here, before it touches the firewall and the token
/// of the first.
pub(super) async fn bind(settings: LocalApi) -> anyhow::Result<Bound> {
    let listener = listen(&settings.address)
        .await
        .with_context(|| format!("listen tcp {}", settings.address))?;
    Ok(Bound { listener, settings })
}

/// An address without a host is every address of the host.
async fn listen(address: &str) -> io::Result<TcpListener> {
    let Some(port) = address.strip_prefix(':') else {
        return TcpListener::bind(address).await;
    };
    let port = port.parse().map_err(io::Error::other)?;
    // The second for a host without IPv6.
    let every: [SocketAddr; 2] = [
        (Ipv6Addr::UNSPECIFIED, port).into(),
        (Ipv4Addr::UNSPECIFIED, port).into(),
    ];
    TcpListener::bind(&every[..]).await
}

/// `None` only when writing the tokens panicked.
pub(super) async fn serve(
    api: Bound,
    parts: &Parts,
    stop: CancellationToken,
) -> Option<JoinHandle<Result<(), ServeError>>> {
    let Bound { listener, settings } = api;
    let address = settings.address.clone();
    // The token files are synced to disk: off the async workers.
    let published = spawn_blocking(move || publish(&settings)).await;
    let (token, jail_token) = match published {
        Ok(tokens) => tokens,
        Err(error) => {
            tracing::error!("local API not served: {error}");
            return None;
        }
    };
    let services = Services {
        firewall: parts.firewall.clone(),
        trace: parts.tracing.as_ref().map(|part| part.runtime.clone()),
        enforcer: parts.tracing.as_ref().map(|part| part.enforcer.clone()),
        jail_token,
    };
    tracing::info!("agent http listening on http://{address}");
    Some(tokio::spawn(wafio_host_local_api::serve(
        listener, token, services, stop,
    )))
}

/// The API runs without a token file, closed to all: the firewall must not stop for it.
fn publish(settings: &LocalApi) -> (LocalToken, Option<LocalToken>) {
    let (token, written) =
        LocalToken::publish(&settings.token_file, settings.token_group.as_deref());
    let file = settings.token_file.display();
    match written {
        Ok(()) => tracing::info!(
            "local API: token written to {file}; every local route except /healthz requires it"
        ),
        Err(error @ TokenError::Group(_)) => tracing::warn!(
            "WARNING: local API: token written to {file} for root only: {error}; every local route except /healthz \
             requires it"
        ),
        Err(error) => tracing::warn!(
            "WARNING: local API: token not written to {file}: {error}; every local call except /healthz is refused \
             until restart"
        ),
    }
    let jail_token = LocalToken::publish_jail(
        &settings.token_file,
        settings.jail_token_group.as_deref(),
        settings.token_group.as_deref(),
    );
    (token, jail_token)
}

#[cfg(test)]
mod tests;

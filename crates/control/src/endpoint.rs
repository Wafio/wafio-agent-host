//! The configured address of the control plane, and the TCP endpoints it stands for.

use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};

/// As many as the dataplane keeps a pass-through for.
pub(crate) const MAX_ENDPOINTS: usize = 16;
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(3);

/// What a control plane address names now, for a caller that pins it before it applies a saved firewall policy.
/// Empty when the address does not parse or resolve.
pub async fn control_plane_endpoints(address: &str) -> Vec<SocketAddr> {
    let resolved = match Server::parse(address) {
        Some(server) => server.resolve().await,
        None => Err("want host:port".into()),
    };
    resolved.unwrap_or_else(|error| {
        tracing::warn!("[ebpf-grpc] control-plane address not resolved: {error}");
        Vec::new()
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Server {
    /// Without brackets; an IPv6 literal may carry a zone.
    pub host: String,
    pub port: u16,
}

impl Server {
    /// Takes `host:port`, also behind a scheme such as `dns:///`.
    pub(crate) fn parse(address: &str) -> Option<Self> {
        let mut address = address.trim();
        if let Some((_, rest)) = address.rsplit_once("://") {
            address = rest.strip_prefix('/').unwrap_or(rest);
        }
        let (host, port) = address.rsplit_once(':')?;
        let host = match host.strip_prefix('[') {
            Some(literal) => literal.strip_suffix(']')?,
            None if host.contains(':') => return None,
            None => host,
        };
        if host.is_empty()
            || host.contains(['[', ']', '/'])
            || !port.bytes().all(|byte| byte.is_ascii_digit())
        {
            return None;
        }
        let port = port.parse().ok().filter(|port| *port != 0)?;
        Some(Self {
            host: host.into(),
            port,
        })
    }

    /// The name the server certificate must carry, unless the settings name another.
    pub(crate) fn name(&self) -> &str {
        self.host
            .split_once('%')
            .map_or(&self.host, |(name, _)| name)
    }

    /// `host:port` as a URI writes it.
    pub(crate) fn authority(&self) -> String {
        let name = self.name();
        if name.contains(':') {
            format!("[{name}]:{}", self.port)
        } else {
            format!("{name}:{}", self.port)
        }
    }

    /// The address when the host needs no lookup.
    pub(crate) fn literal(&self) -> Option<IpAddr> {
        self.name().parse().ok()
    }

    /// At least one endpoint, or why there is none.
    pub(crate) async fn resolve(&self) -> Result<Vec<SocketAddr>, String> {
        let answers = match self.literal() {
            Some(literal) => vec![literal],
            None => {
                let lookup = tokio::net::lookup_host((self.host.as_str(), self.port));
                tokio::time::timeout(LOOKUP_TIMEOUT, lookup)
                    .await
                    .map_err(|_| format!("lookup of {} timed out", self.host))?
                    .map_err(|error| format!("lookup of {}: {error}", self.host))?
                    .map(|answer| answer.ip())
                    .collect()
            }
        };
        let endpoints = self.endpoints(answers);
        if endpoints.is_empty() {
            return Err(format!("{} resolved to no usable address", self.host));
        }
        Ok(endpoints)
    }

    /// The usable ones of `answers`: unique, specified, at most [`MAX_ENDPOINTS`].
    pub(crate) fn endpoints(&self, answers: Vec<IpAddr>) -> Vec<SocketAddr> {
        let mut endpoints = Vec::new();
        for answer in answers {
            let answer = answer.to_canonical();
            let endpoint = SocketAddr::new(answer, self.port);
            if !answer.is_unspecified() && !endpoints.contains(&endpoint) {
                endpoints.push(endpoint);
                if endpoints.len() == MAX_ENDPOINTS {
                    break;
                }
            }
        }
        endpoints
    }
}

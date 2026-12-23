//! One GET or HEAD over HTTP or HTTPS, with redirects and a cap on the body.

use std::{fmt::Display, io, net::SocketAddr, sync::Arc, time::Duration};

use bytes::Bytes;
use http_body_util::{BodyExt, Empty, Limited};
use hyper::{
    Method, Request, Response, StatusCode, Uri, body::Incoming, client::conn::http1, header,
    http::uri::Authority,
};
use hyper_util::rt::TokioIo;
use rustls::{ClientConfig, RootCertStore, crypto::ring, pki_types::ServerName};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::{TcpStream, lookup_host},
    time::timeout,
};
use tokio_rustls::TlsConnector;

use super::{FetchError, proxy::Proxy};

pub(super) const USER_AGENT: &str = "WAFio/1.0 (security-data-fetcher)";
/// The requests one address may lead to, its redirects included.
const MAX_REQUESTS: usize = 10;
/// How long one address of a host may take to connect, so that one that drops packets leaves time for the next.
const CONNECT: Duration = Duration::from_secs(5);
/// The same for the question whether a file is there, which has less time in all.
const PROBE_CONNECT: Duration = Duration::from_secs(2);

/// What one request may cost.
#[derive(Clone, Copy)]
pub(super) struct Limits {
    pub body: usize,
    /// For the question whether a file is there.
    pub probe: Duration,
    /// From the connection to the last byte of the body.
    pub download: Duration,
}

impl Limits {
    pub const DEFAULT: Self = Self {
        body: 128 << 20,
        probe: Duration::from_secs(10),
        download: Duration::from_secs(600),
    };
}

pub(super) struct Client {
    roots: Arc<RootCertStore>,
    limits: Limits,
    proxy: Option<Proxy>,
}

impl Client {
    /// Trusts the roots of the host. Without any, an HTTPS request fails at the certificate.
    pub fn system(limits: Limits) -> Self {
        let mut roots = RootCertStore::empty();
        roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
        Self::trusting(roots, limits)
    }

    pub fn trusting(roots: RootCertStore, limits: Limits) -> Self {
        Self {
            roots: Arc::new(roots),
            limits,
            proxy: None,
        }
    }

    /// Sends HTTPS requests through `url`, except to the hosts `no_proxy` names.
    pub fn proxied(mut self, url: Option<&str>, no_proxy: Option<&str>) -> Self {
        self.proxy = Proxy::new(url, no_proxy);
        self
    }

    pub async fn head(&self, url: &str) -> Result<StatusCode, FetchError> {
        let answer = async { Ok(self.follow(Method::HEAD, url).await?.status()) };
        timeout(self.limits.probe, answer)
            .await
            .unwrap_or_else(|_| Err(failed(url, "timed out")))
    }

    /// The status, and the body when the status is 200.
    pub async fn get(&self, url: &str) -> Result<(StatusCode, Bytes), FetchError> {
        let answer = async {
            let response = self.follow(Method::GET, url).await?;
            let status = response.status();
            if status != StatusCode::OK {
                return Ok((status, Bytes::new()));
            }
            let body = Limited::new(response.into_body(), self.limits.body);
            match body.collect().await {
                Ok(body) => Ok((status, body.to_bytes())),
                Err(error) => Err(failed(url, format!("read the body: {error}"))),
            }
        };
        timeout(self.limits.download, answer)
            .await
            .unwrap_or_else(|_| Err(failed(url, "timed out")))
    }

    /// The first answer that is not a redirect.
    async fn follow(&self, method: Method, url: &str) -> Result<Response<Incoming>, FetchError> {
        let mut at: Uri = url.parse().map_err(|error| failed(url, error))?;
        for _ in 0..MAX_REQUESTS {
            let fail = |reason: String| failed(&at.to_string(), reason);
            let response = self.exchange(&method, &at).await.map_err(fail)?;
            let moved = matches!(response.status().as_u16(), 301 | 302 | 303 | 307 | 308);
            let Some(location) = response.headers().get(header::LOCATION).filter(|_| moved) else {
                return Ok(response);
            };
            let location = location
                .to_str()
                .map_err(|_| fail("a redirect to an invalid address".into()))?;
            at = redirect_target(&at, location).map_err(|reason| fail(reason.into()))?;
        }
        Err(failed(url, "too many redirects"))
    }

    async fn exchange(&self, method: &Method, url: &Uri) -> Result<Response<Incoming>, String> {
        let secure = match url.scheme_str() {
            Some("https") => true,
            Some("http") => false,
            _ => return Err("not an HTTP address".into()),
        };
        let authority = url.authority().ok_or("no host in the address")?;
        let host = authority.host().trim_matches(['[', ']']);
        let port = authority
            .port_u16()
            .unwrap_or(if secure { 443 } else { 80 });
        let wait = match *method == Method::HEAD {
            true => PROBE_CONNECT,
            false => CONNECT,
        };
        let proxy = self.proxy.as_ref();
        let tcp = match proxy.filter(|proxy| secure && !proxy.bypasses(host, port)) {
            Some(proxy) => {
                proxy
                    .tunnel(&format!("{}:{port}", authority.host()), wait)
                    .await?
            }
            None => dial(host, port, wait).await?,
        };
        let request = Request::builder()
            .method(method)
            .uri(url.path_and_query().map_or("/", |path| path.as_str()))
            .header(header::HOST, authority.as_str())
            .header(header::USER_AGENT, USER_AGENT)
            .body(Empty::<Bytes>::new())
            .map_err(text)?;
        if !secure {
            return send(tcp, request).await;
        }
        let name = ServerName::try_from(host.to_owned()).map_err(text)?;
        let tls = self.tls()?.connect(name, tcp).await.map_err(text)?;
        send(tls, request).await
    }

    // rustls marks ring as deprecated for lacking post-quantum key exchange; it is the only provider built here.
    #[expect(deprecated)]
    fn tls(&self) -> Result<TlsConnector, String> {
        let config = ClientConfig::builder_with_provider(Arc::new(ring::default_provider()))
            .with_safe_default_protocol_versions()
            .map_err(text)?
            .with_root_certificates(self.roots.clone())
            .with_no_client_auth();
        Ok(TlsConnector::from(Arc::new(config)))
    }
}

/// A download error that names the host and nothing else of the address: the query may hold the licence key.
pub(super) fn failed(url: &str, reason: impl Display) -> FetchError {
    let host = url
        .parse::<Uri>()
        .ok()
        .and_then(|url| url.host().map(str::to_owned));
    FetchError::Download {
        host: host.unwrap_or_else(|| "an invalid address".into()),
        reason: reason.to_string(),
    }
}

pub(super) fn text(error: impl Display) -> String {
    error.to_string()
}

/// Connects to the first address of `host` that takes the connection.
pub(super) async fn dial(host: &str, port: u16, wait: Duration) -> Result<TcpStream, String> {
    let addresses = lookup_host((host, port)).await.map_err(text)?;
    connect(addresses, wait).await.map_err(text)
}

pub(super) async fn connect(
    addresses: impl Iterator<Item = SocketAddr>,
    wait: Duration,
) -> io::Result<TcpStream> {
    let mut failed = io::Error::new(io::ErrorKind::NotFound, "the host has no address");
    for address in addresses {
        match timeout(wait, TcpStream::connect(address)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(error)) => failed = error,
            Err(_) => failed = io::ErrorKind::TimedOut.into(),
        }
    }
    Err(failed)
}

async fn send<S>(stream: S, request: Request<Empty<Bytes>>) -> Result<Response<Incoming>, String>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, connection) = http1::handshake(TokioIo::new(stream)).await.map_err(text)?;
    // Moves the bytes until the body is read or dropped; what goes wrong shows in the request or the body.
    tokio::spawn(connection);
    sender.send_request(request).await.map_err(text)
}

/// Resolves a `Location` against the address that answered with it. A step from HTTPS down to anything else is refused:
/// the database would travel where anyone on the path can replace it.
pub(super) fn redirect_target(from: &Uri, location: &str) -> Result<Uri, &'static str> {
    let scheme = from.scheme_str().unwrap_or_default();
    let authority = from.authority().map_or("", Authority::as_str);
    let absolute = match location.parse::<Uri>() {
        Ok(target) if target.scheme().is_some() => location.to_owned(),
        _ if location.starts_with("//") => format!("{scheme}:{location}"),
        _ if location.starts_with('/') => format!("{scheme}://{authority}{location}"),
        _ => {
            let directory = from
                .path()
                .rsplit_once('/')
                .map_or("", |(before, _)| before);
            format!("{scheme}://{authority}{directory}/{location}")
        }
    };
    let target: Uri = absolute
        .parse()
        .map_err(|_| "a redirect to an invalid address")?;
    if scheme == "https" && target.scheme_str() != Some("https") {
        return Err("a redirect from HTTPS to plain HTTP");
    }
    Ok(target)
}

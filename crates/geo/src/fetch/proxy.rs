//! The forward proxy of HTTPS downloads: which hosts go through it, and the tunnel it opens with `CONNECT`.

use std::{net::IpAddr, time::Duration};

use hyper::http::uri::Authority;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

use super::http::{USER_AGENT, dial, text};

/// Far above the status line and headers a proxy answers `CONNECT` with.
const MAX_HEAD: usize = 16 << 10;

pub(super) struct Proxy {
    /// As configured: read when a request needs it, so that a setting which cannot be used stops no direct download.
    url: String,
    no_proxy: String,
}

/// The proxy's address and the `Proxy-Authorization` value of its user.
struct Endpoint {
    host: String,
    port: u16,
    authorization: Option<String>,
}

impl Proxy {
    /// `None` without a proxy.
    pub fn new(url: Option<&str>, no_proxy: Option<&str>) -> Option<Self> {
        let url = url.map(str::trim).filter(|url| !url.is_empty())?;
        Some(Self {
            url: url.to_owned(),
            no_proxy: no_proxy.unwrap_or_default().to_owned(),
        })
    }

    /// Whether `host` is reached directly: this machine always, and what an entry of `no_proxy` names.
    pub fn bypasses(&self, host: &str, port: u16) -> bool {
        let host = host.to_ascii_lowercase();
        let address: Option<IpAddr> = host.parse().ok();
        if host == "localhost" || address.is_some_and(|ip| ip.to_canonical().is_loopback()) {
            return true;
        }
        let mut entries = self.no_proxy.split(',').map(str::trim);
        entries.any(|entry| names(&entry.to_ascii_lowercase(), &host, address, port))
    }

    /// A connection that carries what is written to `target`, a `host:port`.
    pub async fn tunnel(&self, target: &str, wait: Duration) -> Result<TcpStream, String> {
        let proxy = endpoint(&self.url)?;
        let failed = |error| format!("proxy: {error}");
        let mut stream = dial(&proxy.host, proxy.port, wait).await.map_err(failed)?;
        let mut request =
            format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nUser-Agent: {USER_AGENT}\r\n");
        if let Some(authorization) = proxy.authorization {
            request.push_str(&format!("Proxy-Authorization: {authorization}\r\n"));
        }
        request.push_str("\r\n");
        stream
            .write_all(request.as_bytes())
            .await
            .map_err(text)
            .map_err(failed)?;
        // One byte at a time: what follows the head belongs to the tunnel.
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            if head.len() == MAX_HEAD {
                return Err("proxy: its answer is too long".into());
            }
            head.push(stream.read_u8().await.map_err(text).map_err(failed)?);
        }
        let mut words = head.split(|&byte| byte == b' ' || byte == b'\r');
        match (words.next(), words.next()) {
            (Some(version), Some(b"200")) if version.starts_with(b"HTTP/") => Ok(stream),
            (_, code) => {
                let code = code.unwrap_or_default();
                let code = String::from_utf8_lossy(&code[..code.len().min(3)]);
                Err(format!("proxy: it answered CONNECT with HTTP {code}"))
            }
        }
    }
}

/// Whether one entry of `no_proxy` names a host: `*`, a domain with its subdomains, `.domain` for the subdomains alone,
/// an address or a CIDR block, each but the block with an optional port.
fn names(entry: &str, host: &str, address: Option<IpAddr>, port: u16) -> bool {
    if entry == "*" {
        return true;
    }
    if let Some((network, bits)) = entry.split_once('/') {
        return address.is_some_and(|ip| in_block(ip, network, bits));
    }
    if let Ok(ip) = entry.parse::<IpAddr>() {
        return address == Some(ip);
    }
    let name = match entry.rsplit_once(':') {
        Some((name, wanted)) if wanted.parse() == Ok(port) => name,
        Some(_) => return false,
        None => entry,
    };
    let name = name.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = name.parse::<IpAddr>() {
        return address == Some(ip);
    }
    let name = name.strip_prefix('*').unwrap_or(name);
    if name.starts_with('.') {
        return host.ends_with(name);
    }
    !name.is_empty()
        && host
            .strip_suffix(name)
            .is_some_and(|below| below.is_empty() || below.ends_with('.'))
}

fn in_block(address: IpAddr, network: &str, bits: &str) -> bool {
    let (Ok(network), Ok(bits)) = (network.parse::<IpAddr>(), bits.parse::<u32>()) else {
        return false;
    };
    let (network, address, width) = match (network, address) {
        (IpAddr::V4(n), IpAddr::V4(a)) => (u32::from(n).into(), u32::from(a).into(), 32),
        (IpAddr::V6(n), IpAddr::V6(a)) => (u128::from(n), u128::from(a), 128),
        _ => return false,
    };
    bits <= width && (network ^ address).checked_shr(width - bits).unwrap_or(0) == 0
}

/// Reads the setting. No error quotes more of it than the scheme: it holds the password.
fn endpoint(url: &str) -> Result<Endpoint, String> {
    let is_scheme = |s: &str| {
        s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b))
    };
    let address = match url
        .split_once("://")
        .filter(|(scheme, _)| is_scheme(scheme))
    {
        Some((scheme, rest)) if scheme.eq_ignore_ascii_case("http") => rest,
        Some((scheme, _)) => return Err(format!("proxy: unsupported scheme {scheme:?}")),
        None => url,
    };
    let (user, host) = match address.rsplit_once('@') {
        Some((user, host)) => (Some(user), host),
        None => (None, address),
    };
    let host = host.split(['/', '?', '#']).next().unwrap_or_default();
    let authority: Authority = host.parse().map_err(|_| "proxy: invalid address")?;
    Ok(Endpoint {
        host: authority.host().trim_matches(['[', ']']).to_owned(),
        port: authority.port_u16().unwrap_or(80),
        authorization: user.map(basic),
    })
}

/// The `Basic` credentials of a `user[:password]` as it stands in an address.
fn basic(user: &str) -> String {
    let (name, password) = user.split_once(':').unwrap_or((user, ""));
    let mut plain = percent_decoded(name);
    plain.push(b':');
    plain.extend(percent_decoded(password));
    format!("Basic {}", base64(&plain))
}

fn percent_decoded(text: &str) -> Vec<u8> {
    let mut rest = text.as_bytes();
    let mut decoded = Vec::with_capacity(rest.len());
    while let Some((&first, tail)) = rest.split_first() {
        let escaped = (first == b'%')
            .then(|| tail.get(..2))
            .flatten()
            .and_then(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok());
        decoded.push(escaped.unwrap_or(first));
        rest = if escaped.is_some() { &tail[2..] } else { tail };
    }
    decoded
}

fn base64(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut encoded = String::new();
    for chunk in bytes.chunks(3) {
        let mut word = [0; 4];
        word[1..=chunk.len()].copy_from_slice(chunk);
        let word = u32::from_be_bytes(word);
        for at in 0..4 {
            let digit = DIGITS[(word >> (18 - 6 * at)) as usize & 63];
            encoded.push(if at <= chunk.len() {
                char::from(digit)
            } else {
                '='
            });
        }
    }
    encoded
}

#[cfg(test)]
mod tests;

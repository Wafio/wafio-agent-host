//! All that the jail token may do: put one address into the jail for a time. Its holder is the WAF agent, which takes
//! requests from the network.

use std::net::IpAddr;

use hyper::body::Incoming;
use serde::Deserialize;
use serde_json::Value;
use wafio_host_model::firewall::IpEntry;

use crate::request::{self, from_object, object};

const MAX_BODY: usize = 4 << 10;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Push {
    entries: Vec<Value>,
    origin: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Jailed {
    ip: IpAddr,
    ttl_ms: i64,
}

/// The entry of a body that is one jail push.
pub(crate) async fn entry(body: Incoming) -> Option<IpEntry> {
    let body = request::body(body, MAX_BODY).await.ok()?;
    let push: Push = object(&body).ok()?;
    let [jailed] = <[Value; 1]>::try_from(push.entries).ok()?;
    let Jailed { ip, ttl_ms } = from_object(jailed).ok()?;
    (push.origin == crate::firewall_changes::JAIL && ttl_ms > 0).then(|| IpEntry {
        ip: ip.to_string(),
        ttl_ms,
        ..IpEntry::default()
    })
}

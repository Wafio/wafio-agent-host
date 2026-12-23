//! What the jail token opens, and what it does not.

use serde_json::json;
use wafio_host_bpf::{
    abi::{IpKey, IpListVal},
    fake::{FakeMap, firewall_maps},
};

use super::{
    fakes::{FakeFirewall, FakeTrace, Mode},
    support::{Log, Server, api},
};
use crate::LocalToken;

const JAIL: &str = "Bearer jail-token";
const BLOCKLIST: &str = "/api/ebpf/blocklist";

/// A server with both tokens over maps in memory, and its jail.
async fn jail_host() -> (Server, FakeMap<IpKey, IpListVal>) {
    let mut maps = firewall_maps();
    let jail = FakeMap::new(16);
    maps.jail = jail.boxed();
    let firewall = FakeFirewall::over(Mode::Live, maps, 16);
    let mut host = api(Some(firewall), None::<FakeTrace>, None);
    host.jail_token = Some(LocalToken::fixed("jail-token"));
    (Server::start(host).await, jail)
}

/// A push of `entries`, with `rest` after them.
fn push(entries: &str, rest: &str) -> String {
    format!(r#"{{"entries":[{entries}]{rest}}}"#)
}

#[tokio::test]
async fn the_jail_token_puts_one_address_into_the_jail() {
    let (server, jail) = jail_host().await;
    let log = Log::capture();
    let body = push(
        r#"{"ip":"203.0.113.99","ttl_ms":1800000}"#,
        r#","origin":"jail""#,
    );
    let reply = server
        .call("POST", BLOCKLIST, Some(JAIL), Some(&body))
        .await;
    assert_eq!(reply.status, 200, "{}", reply.text());
    assert_eq!(reply.json(), json!({ "added": 1 }));
    assert_eq!(jail.entries().len(), 1);
    let lines = log.lines("local API");
    assert!(lines[0].ends_with(" -> 200"), "{lines:?}");
}

#[tokio::test]
async fn anything_else_with_the_jail_token_is_refused_like_no_token() {
    let (server, jail) = jail_host().await;
    let one = r#"{"ip":"203.0.113.99","ttl_ms":1000}"#;
    let origin = r#","origin":"jail""#;
    let good = push(one, origin);
    let bodies = [
        String::new(),
        "[]".to_owned(),
        push(one, ""),
        push(one, r#","origin":"manual""#),
        push("", origin),
        push(&format!("{one},{one}"), origin),
        push(one, &format!(r#"{origin},"more":true"#)),
        push(r#"{"ip":"203.0.113.99"}"#, origin),
        push(r#"{"ip":"203.0.113.99","ttl_ms":0}"#, origin),
        push(r#"{"ip":"203.0.113.99","ttl_ms":-1}"#, origin),
        push(r#"{"ip":"203.0.113.0/24","ttl_ms":1000}"#, origin),
        push(r#"{"ip":"example.com","ttl_ms":1000}"#, origin),
        push(r#"{"ip":"203.0.113.99","ttl_ms":1000,"ports":[]}"#, origin),
        push(r#"["203.0.113.99",1000]"#, origin),
        format!("{good}{}", " ".repeat(4 << 10)),
    ];
    let unknown = server.call("POST", BLOCKLIST, None, Some(&good)).await;
    for body in &bodies {
        let reply = server.call("POST", BLOCKLIST, Some(JAIL), Some(body)).await;
        assert_eq!(reply.golden(), unknown.golden(), "{body}");
    }
    for (method, path) in [
        ("GET", BLOCKLIST),
        ("PUT", BLOCKLIST),
        ("DELETE", BLOCKLIST),
        ("POST", "/api/ebpf/blocklist/"),
        ("POST", "/api/ebpf/allowlist"),
        ("POST", "/api/ebpf/egress-blocklist"),
        ("PUT", "/api/ebpf/config"),
        ("GET", "/api/ebpf/status"),
        ("GET", "/api/ebpf/stream"),
    ] {
        let reply = server.call(method, path, Some(JAIL), Some(&good)).await;
        assert_eq!(reply.status, 401, "{method} {path}");
    }
    let other = server
        .call("POST", BLOCKLIST, Some("Bearer other"), Some(&good))
        .await;
    assert_eq!(other.status, 401);
    assert!(jail.entries().is_empty());
}

#[tokio::test]
async fn an_address_of_this_host_is_not_jailed() {
    let (server, jail) = jail_host().await;
    let body = push(r#"{"ip":"127.0.0.1","ttl_ms":1000}"#, r#","origin":"jail""#);
    let reply = server
        .call("POST", BLOCKLIST, Some(JAIL), Some(&body))
        .await;
    assert_eq!(reply.status, 400);
    assert_eq!(reply.json()["code"], "BLOCKLIST_LOCAL_ADDRESS");
    assert!(jail.entries().is_empty());
}

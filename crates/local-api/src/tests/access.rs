//! Who gets in, and what the log says about it.

use wafio_host_protect::Background;

use super::{
    fakes::{FakeFirewall, FakeTrace, Mode, enforcer},
    support::{BEARER, Log, Server, TOKEN, api},
};

async fn running_host() -> (Server, Background) {
    let (enforcer, protect) = enforcer();
    let firewall = FakeFirewall::new(Mode::NoMaps);
    let api = api(Some(firewall), Some(FakeTrace::new()), Some(enforcer));
    (Server::start(api).await, protect)
}

#[tokio::test]
async fn only_healthz_answers_without_the_token() {
    let (server, _protect) = running_host().await;
    for path in [
        "/api/ebpf/status",
        "/api/ebpf/blocklist",
        "/api/ebpf/trace/status",
        "/api/ebpf/trace/enforcement-log",
        "/api/ebpf/stream",
        "/api/ebpf/nothing",
        "/internal/config",
        "/v1/analyze",
        "/healthz/../internal/config",
        "/HEALTHZ",
        "/nope",
    ] {
        for method in ["GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS", "PATCH"] {
            let reply = server.call(method, path, None, None).await;
            assert_eq!(reply.status, 401, "{method} {path}");
        }
    }
    let open = server.call("GET", "/healthz", None, None).await;
    assert_eq!(open.status, 200);
    assert_eq!(open.headers["server"], "wafio-agent");
    for path in ["/internal/config", "/v1/analyze", "/nope"] {
        assert_eq!(server.get(path).await.status, 404, "{path}");
    }
}

/// A wrong token learns nothing about which routes exist.
#[tokio::test]
async fn a_refusal_is_the_same_for_every_path() {
    let (server, _protect) = running_host().await;
    let refusal = |path: &'static str, authorization: Option<String>| {
        let server = &server;
        async move {
            let reply = server
                .call("GET", path, authorization.as_deref(), None)
                .await;
            reply.golden()
        }
    };
    let truncated = format!("Bearer {}", &TOKEN[..TOKEN.len() - 1]);
    let other_scheme = format!("Basic {TOKEN}");
    let first = refusal("/api/ebpf/status", None).await;
    let wrong = [
        None,
        Some(truncated),
        Some(other_scheme),
        Some(TOKEN.to_owned()),
        Some("Bearer wrong".to_owned()),
    ];
    for authorization in wrong {
        for path in ["/api/ebpf/status", "/api/ebpf/absent", "/absent"] {
            assert_eq!(refusal(path, authorization.clone()).await, first, "{path}");
        }
    }
}

#[tokio::test]
async fn each_change_is_logged_without_the_token() {
    let (server, _protect) = running_host().await;
    let log = Log::capture();
    let wrong = format!("Bearer {}", &TOKEN[1..]);
    let entries = r#"{"entries":[{"ip":"192.0.2.9"}]}"#;

    server.get("/api/ebpf/status").await;
    server.call("GET", "/api/ebpf/status", None, None).await;
    server
        .call("POST", "/api/ebpf/blocklist", Some(&wrong), Some(entries))
        .await;
    server.send("DELETE", "/api/ebpf/blocklist", entries).await;

    let lines = log.lines("local API");
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(
        lines[0].contains(r#"local API: refused POST "/api/ebpf/blocklist" from 127.0.0.1:"#),
        "{lines:?}"
    );
    assert!(
        lines[0].ends_with(": missing or invalid token"),
        "{lines:?}"
    );
    assert!(
        lines[1].contains(r#"local API: DELETE "/api/ebpf/blocklist" from 127.0.0.1:"#),
        "{lines:?}"
    );
    assert!(lines[1].ends_with(" -> 200"), "{lines:?}");
    for given in [TOKEN, &TOKEN[1..], BEARER] {
        assert!(!lines.iter().any(|line| line.contains(given)), "{lines:?}");
    }
}

#[tokio::test]
async fn a_long_path_is_cut_short_in_the_log() {
    let (server, _protect) = running_host().await;
    let log = Log::capture();
    let path = format!("/api/{}", "a".repeat(4000));
    server.call("POST", &path, None, None).await;
    let lines = log.lines("local API");
    assert!(lines[0].len() < 400, "{}", lines[0].len());
}

//! Changes through the API to a real firewall over maps in memory, and the parts `serve` takes.

use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use wafio_host_bpf::{
    Map, MapError, TraceAttachReport,
    fake::{FakeMap, firewall_maps, trace_maps},
};
use wafio_host_enrich::{Containers, SocketList};
use wafio_host_firewall::Firewall;
use wafio_host_protect::{ProtectSettings, ProtectedSet};
use wafio_host_trace::{TraceRuntime, TraceSettings};

use super::{
    fakes::{FakeFirewall, FakeTrace, Mode, enforcer, map_sizes, settings},
    support::{BEARER, Server, TOKEN, api, call},
};
use crate::{LocalToken, Services, serve, sources::HostFirewall};

const BLOCKLIST: &str = "/api/ebpf/blocklist";
const RULES: &str = "/api/ebpf/port-policies";
const EGRESS: &str = "/api/ebpf/egress-blocklist";

async fn live(firewall: FakeFirewall) -> Server {
    Server::start(api(Some(firewall), None::<FakeTrace>, None)).await
}

/// Sends and expects 200.
async fn done(server: &Server, method: &str, path: &str, body: &str) -> Value {
    let reply = server.send(method, path, body).await;
    assert_eq!(reply.status, 200, "{method} {path}: {}", reply.text());
    reply.json()
}

async fn count(server: &Server, path: &str) -> Value {
    server.get(path).await.json()["count"].take()
}

#[tokio::test]
async fn list_entries_are_added_listed_and_removed() {
    let server = live(FakeFirewall::new(Mode::Live)).await;
    for path in [BLOCKLIST, "/api/ebpf/allowlist"] {
        let body = r#"{"entries":[{"ip":"192.0.2.9"},{"ip":"198.51.100.0/24"}]}"#;
        assert_eq!(
            done(&server, "POST", path, body).await,
            json!({ "added": 2 })
        );
        assert_eq!(count(&server, path).await, 2, "{path}");
        assert_eq!(
            count(&server, &format!("{path}?limit=1")).await,
            1,
            "{path}"
        );
        let removed = done(&server, "DELETE", path, body).await;
        assert_eq!(removed, json!({ "removed": 2 }), "{path}");
        assert_eq!(count(&server, path).await, 0, "{path}");
    }
    let body = r#"{"entries":[{"ip":"nonsense"}]}"#;
    let bad = server.send("POST", BLOCKLIST, body).await;
    assert_eq!(bad.status, 400);
    assert_eq!(bad.json()["code"], "INVALID_IP");
}

#[tokio::test]
async fn one_local_address_refuses_the_whole_request() {
    let server = live(FakeFirewall::new(Mode::Live)).await;
    let body = r#"{"entries":[{"ip":"192.0.2.9"},{"ip":"127.0.0.0/8"}]}"#;
    for origin in ["", "jail"] {
        let body = body.replacen('{', &format!(r#"{{"origin":"{origin}","#), 1);
        let reply = server.send("POST", BLOCKLIST, &body).await;
        assert_eq!(reply.status, 400);
        assert_eq!(reply.json()["code"], "BLOCKLIST_LOCAL_ADDRESS");
    }
    assert_eq!(count(&server, BLOCKLIST).await, 0);
}

#[tokio::test]
async fn a_full_jail_is_told_by_the_status() {
    let mut maps = firewall_maps();
    maps.jail = FakeMap::new(1).boxed();
    let server = live(FakeFirewall::over(Mode::Live, maps, 16)).await;
    let jail =
        |ip: &str| format!(r#"{{"origin":"jail","entries":[{{"ip":"{ip}","ttl_ms":60000}}]}}"#);
    let first = done(&server, "POST", BLOCKLIST, &jail("192.0.2.1")).await;
    assert_eq!(first, json!({ "added": 1 }));
    let full = server.send("POST", BLOCKLIST, &jail("192.0.2.2")).await;
    assert_eq!(full.status, 409, "{}", full.text());
    assert_eq!(full.json()["code"], "IP_LIST_FULL");
    assert_eq!(full.json()["added"], 0);
    let again = done(&server, "POST", BLOCKLIST, &jail("192.0.2.1")).await;
    assert_eq!(again, json!({ "added": 1 }));
}

#[tokio::test]
async fn port_rules_are_added_and_removed() {
    let server = live(FakeFirewall::new(Mode::Live)).await;
    let body = r#"[{"port":8080},{"port":0},{"port":53,"proto":"udp","action":"allow"}]"#;
    let added = done(&server, "POST", RULES, body).await;
    assert_eq!(
        added,
        json!({ "status": "ok", "added": 2, "errors": ["port is required"] })
    );
    let listed = server.get(RULES).await.json();
    assert_eq!(listed["count"], 2);
    let rules = listed["policies"].as_array().expect("rules");
    let web = rules
        .iter()
        .find(|rule| rule["port"] == 8080)
        .expect("the rule");
    assert_eq!(
        (&web["proto"], &web["direction"], &web["action"]),
        (&json!("tcp"), &json!("ingress"), &json!("drop"))
    );
    assert_eq!(count(&server, &format!("{RULES}?limit=1")).await, 1);

    let none = done(&server, "POST", RULES, r#"{"policies":[{"port":0}]}"#).await;
    assert_eq!(none["added"], 0);

    // A protocol or direction that is not known names no rule, least of all another one.
    for body in [
        r#"{"port":8080,"proto":"sctp"}"#,
        r#"{"port":8080,"direction":"sideways"}"#,
    ] {
        let refused = server.send("DELETE", RULES, body).await;
        assert_eq!(refused.status, 400, "{body}: {}", refused.text());
    }
    assert_eq!(count(&server, RULES).await, 2);

    let removed = done(&server, "DELETE", &format!("{RULES}?port=8080"), "").await;
    assert_eq!(
        removed,
        json!({ "status": "ok", "removed": 1, "port": 8080, "proto": "tcp", "direction": "ingress" })
    );
    let gone = server.send("DELETE", RULES, r#"{"port":8080}"#).await;
    assert_eq!(gone.status, 500);
    assert_eq!(gone.json(), json!({ "error": "key does not exist" }));
    done(&server, "DELETE", &format!("{RULES}?port=53&proto=udp"), "").await;
    assert_eq!(count(&server, RULES).await, 0);
}

#[tokio::test]
async fn the_egress_list_takes_one_entry_at_a_time() {
    let mut maps = firewall_maps();
    maps.egress_blocklist = FakeMap::new(1).boxed();
    let server = live(FakeFirewall::over(Mode::Live, maps, 16)).await;
    let first = r#"{"ip":"192.0.2.9"}"#;
    assert_eq!(
        done(&server, "POST", EGRESS, first).await,
        json!({ "status": "ok" })
    );
    let full = server.send("POST", EGRESS, r#"{"ip":"192.0.2.10"}"#).await;
    assert_eq!(full.status, 409, "{}", full.text());
    assert_eq!(full.json()["code"], "IP_LIST_FULL");
    assert_eq!(count(&server, EGRESS).await, 1);
    assert_eq!(
        done(&server, "DELETE", EGRESS, first).await,
        json!({ "status": "ok" })
    );
    let bad = server.send("POST", EGRESS, r#"{"ip":"nonsense"}"#).await;
    assert_eq!(bad.status, 500, "{}", bad.text());
}

#[tokio::test]
async fn settings_are_written_and_read_back() {
    let server = live(FakeFirewall::new(Mode::Live)).await;
    let config = r#"{"global":{"enabled":true,"monitor_only":true}}"#;
    let written = done(&server, "PUT", "/api/ebpf/config", config).await;
    assert_eq!(written, json!({ "status": "ok" }));
    let read = server.get("/api/ebpf/config").await.json();
    assert_eq!(read["global"]["monitor_only"], true);

    let countries = r#"{"countries":[{"code":"ID","blocked":true}]}"#;
    done(&server, "PUT", "/api/ebpf/geo/blocked", countries).await;
    let read = server.get("/api/ebpf/geo/blocked").await.json();
    assert_eq!(read["countries"], json!(["ID"]));
    assert_eq!(read["count"], 1);

    let policy = "/api/ebpf/port-policies/config";
    let off = r#"{"enabled":false,"default_ingress":"allow","default_egress":"allow"}"#;
    done(&server, "PUT", policy, off).await;
    assert_eq!(server.get(policy).await.json()["default_ingress"], "allow");
    // A default that would deny without connection tracking is refused with its code.
    let deny = r#"{"enabled":true,"default_ingress":"deny","default_egress":"allow"}"#;
    let refused = server.send("PUT", policy, deny).await;
    assert_eq!(refused.status, 400, "{}", refused.text());
    assert_eq!(refused.json()["code"], "CONNTRACK_REQUIRED");
    assert_eq!(server.get(policy).await.json()["default_ingress"], "allow");

    let window = r#"{"rate":{"window_ms":1}}"#;
    let refused = server.send("PUT", "/api/ebpf/config", window).await;
    assert_eq!(refused.status, 500, "{}", refused.text());
    let error = refused.json()["error"].take();
    assert!(
        error.as_str().expect("an error").contains("window_ms"),
        "{error}"
    );
}

#[tokio::test]
async fn a_setting_the_maps_refuse_answers_with_the_reason() {
    let mut maps = firewall_maps();
    let config = FakeMap::array(1);
    config.fail_after(0);
    maps.config = config.boxed();
    let server = live(FakeFirewall::over(Mode::Live, maps, 16)).await;
    let body = r#"{"global":{"enabled":true}}"#;
    let reply = server.send("PUT", "/api/ebpf/config", body).await;
    assert_eq!(reply.status, 500, "{}", reply.text());
    assert_eq!(
        reply.json(),
        json!({ "error": "map: write failed by the test" })
    );
}

/// A map that answers nothing.
struct Unreadable;

fn refused<T>() -> Result<T, MapError> {
    Err(MapError::Missing("unreadable"))
}

impl<K, V> Map<K, V> for Unreadable {
    fn get(&self, _: &K) -> Result<Option<V>, MapError> {
        refused()
    }

    fn insert(&mut self, _: &K, _: &V) -> Result<(), MapError> {
        refused()
    }

    fn insert_new(&mut self, _: &K, _: &V) -> Result<bool, MapError> {
        refused()
    }

    fn remove(&mut self, _: &K) -> Result<bool, MapError> {
        refused()
    }

    fn for_each(&self, _: &mut dyn FnMut(&K, &V)) -> Result<(), MapError> {
        refused()
    }

    fn capacity(&self) -> u32 {
        0
    }
}

#[tokio::test]
async fn a_table_that_cannot_be_read_is_not_answered_as_an_empty_one() {
    let mut maps = firewall_maps();
    maps.conntrack = Box::new(Unreadable);
    maps.bandwidth = Box::new(Unreadable);
    maps.geo_blocked = Box::new(Unreadable);
    let server = live(FakeFirewall::over(Mode::Live, maps, 16)).await;
    for table in ["connections", "bandwidth", "geo/blocked"] {
        let reply = server.get(&format!("/api/ebpf/{table}")).await;
        assert_eq!(reply.status, 500, "{table}: {}", reply.text());
    }
}

fn trace_runtime() -> (TraceRuntime, wafio_host_protect::Background) {
    let agent_pid = std::process::id();
    let fake = trace_maps();
    let (protect, background) =
        ProtectedSet::start(ProtectSettings::default(), fake.protect, agent_pid)
            .expect("a protected set");
    let (enforcer, _) = enforcer();
    let settings = TraceSettings {
        agent_pid,
        load: Default::default(),
        attach: TraceAttachReport::default(),
        demand: None,
        sizes: map_sizes(),
    };
    let containers = Containers::start(SocketList::default()).0;
    let runtime =
        TraceRuntime::without_rings(fake.runtime, enforcer, protect, containers, settings);
    (runtime, background)
}

#[tokio::test]
async fn serve_answers_for_the_parts_it_is_given() {
    let (trace, _trace_protect) = trace_runtime();
    let (enforcer, _protect) = enforcer();
    let services = Services {
        firewall: Some(Firewall::from_maps(firewall_maps(), settings(), None)),
        trace: Some(trace),
        enforcer: Some(enforcer),
        jail_token: None,
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("a port");
    let addr = listener.local_addr().expect("an address");
    let stop = CancellationToken::new();
    let token = LocalToken::fixed(TOKEN);
    let served = tokio::spawn(serve(listener, token, services, stop.clone()));
    let get = async |path: &str| call(addr, "GET", path, Some(BEARER), None).await;

    assert_eq!(
        get("/api/ebpf/status").await.json()["pin_path"],
        "/sys/fs/bpf/wafio"
    );
    assert_eq!(get("/api/ebpf/blocklist").await.status, 200);
    let trace_status = get("/api/ebpf/trace/status").await.json();
    assert_eq!(trace_status["running"], true);
    assert_eq!(trace_status.get("forward_filter"), None);
    assert_eq!(trace_status.get("forward_filter_digest"), None);
    assert_eq!(get("/api/ebpf/trace/config").await.status, 200);
    assert_eq!(get("/api/ebpf/trace/events").await.json(), json!([]));
    assert_eq!(get("/api/ebpf/trace/stats").await.status, 200);
    assert_eq!(get("/api/ebpf/trace/policies/1").await.status, 200);

    stop.cancel();
    served.await.expect("no panic").expect("a clean end");
}

#[tokio::test]
async fn the_routes_read_a_firewall_through_its_handle() {
    let firewall = &Firewall::from_maps(firewall_maps(), settings(), None);
    assert!(HostFirewall::running(firewall));
    assert!(HostFirewall::metrics(firewall).is_ok());
    assert!(
        HostFirewall::connections(firewall, 10)
            .expect("flows")
            .is_empty()
    );
    assert!(
        HostFirewall::bandwidth(firewall, 10)
            .expect("rows")
            .is_empty()
    );
    assert!(HostFirewall::events(firewall, None, 10).records.is_empty());
}

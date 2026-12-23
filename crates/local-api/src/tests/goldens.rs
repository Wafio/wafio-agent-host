//! Replays what the Go agent answered, over HTTP.

use std::collections::BTreeSet;

use serde::Deserialize;
use serde_json::{Value, json};
use wafio_host_golden::{Case, assert_matches, load};
use wafio_host_protect::Background;

use super::{
    fakes::{FakeFirewall, FakeTrace, Mode, blocklist_drop, enforcer, openat},
    support::{Events, Reply, Server, TOKEN, api, parse_frame},
};
use crate::{
    LocalToken,
    sse::{Channel, default_channels, parse_channels},
};

#[derive(Deserialize)]
struct Request {
    method: String,
    path: String,
    authorization: Option<String>,
    body: Option<String>,
}

struct Host {
    server: Server,
    firewall_events: Option<std::sync::Arc<FirewallEvents>>,
    trace_events: std::sync::Arc<TraceEvents>,
    _protect: Background,
}

type FirewallEvents = std::sync::Mutex<
    wafio_host_model::RecentRing<std::sync::Arc<wafio_host_model::firewall::FirewallEvent>>,
>;
type TraceEvents = std::sync::Mutex<
    wafio_host_model::RecentRing<std::sync::Arc<wafio_host_model::trace::TraceEvent>>,
>;

/// The host of a golden `state`. The tracer runs in all of them.
async fn host(state: &str) -> Host {
    let mode = match state {
        "absent" => None,
        "stopped" => Some(Mode::Stopped),
        "running" => Some(Mode::NoMaps),
        "allow" => Some(Mode::GeoAllow),
        other => panic!("unknown state {other}"),
    };
    let firewall = mode.map(FakeFirewall::new);
    let trace = FakeTrace::new();
    let (enforcer, protect) = enforcer();
    let firewall_events = firewall.as_ref().map(|firewall| firewall.events.clone());
    let trace_events = trace.events.clone();
    let server = Server::start(api(firewall, Some(trace), Some(enforcer))).await;
    Host {
        server,
        firewall_events,
        trace_events,
        _protect: protect,
    }
}

async fn send(server: &Server, request: &Request) -> Reply {
    server
        .call(
            &request.method,
            &request.path,
            request.authorization.as_deref(),
            request.body.as_deref(),
        )
        .await
}

/// The values the Go fixture wrote by hand where this port writes its own: the outcome of an event made in a test,
/// and the LSM state of a tracer that never ran.
fn as_fixture(mut value: Value) -> Value {
    match &mut value {
        Value::Object(map) => {
            for (key, value) in map.iter_mut() {
                *value = match (key.as_str(), value.as_str()) {
                    ("activity_outcome", Some("attempt")) => "attempted".into(),
                    ("lsm_state", Some("off")) => "".into(),
                    _ => as_fixture(value.take()),
                };
            }
        }
        Value::Array(list) => {
            for value in list {
                *value = as_fixture(value.take());
            }
        }
        _ => {}
    }
    value
}

#[tokio::test]
async fn routes() {
    #[derive(Deserialize)]
    struct Input {
        request: Request,
        state: String,
    }
    for mut case in load::<Vec<Case<Input>>>("routes") {
        let host = host(&case.input.state).await;
        let request = &mut case.input.request;
        // The golden file records the request as it was authorised.
        request.authorization = None;
        let unauthorized = send(&host.server, request).await;
        let method = std::mem::replace(&mut request.method, "PATCH".to_owned());
        request.authorization = Some(format!("Bearer {TOKEN}"));
        let wrong_method = send(&host.server, request).await;
        request.method = method;
        let authorized = send(&host.server, request).await;
        case.check(&as_fixture(json!({
            "authorized": authorized.golden(),
            "unauthorized": unauthorized.golden(),
            "patch_method": wrong_method.golden(),
        })));
    }
}

#[tokio::test]
async fn sequences() {
    #[derive(Deserialize)]
    struct Input {
        requests: Vec<Request>,
        state: String,
    }
    for file in ["auth", "states", "stream_methods"] {
        for case in load::<Vec<Case<Input>>>(file) {
            let host = host(&case.input.state).await;
            let mut answers = Vec::new();
            for request in &case.input.requests {
                answers.push(send(&host.server, request).await.golden());
            }
            case.check(&as_fixture(Value::from(answers)));
        }
    }
}

#[tokio::test]
async fn stream() {
    #[derive(Deserialize)]
    struct Input {
        state: String,
        channels: String,
        frames_at_connect: usize,
        #[serde(default)]
        events_then_heartbeat: bool,
    }
    for case in load::<Vec<Case<Input>>>("stream") {
        let host = host(&case.input.state).await;
        let query = match case.input.channels.as_str() {
            "" => String::new(),
            channels => format!("?channels={channels}"),
        };
        let mut events = Events::open(host.server.addr, &query).await;
        let mut frames = Vec::new();
        for _ in 0..case.input.frames_at_connect {
            frames.push(events.frame().await.expect("a frame"));
        }
        if case.input.events_then_heartbeat {
            let firewall = host.firewall_events.as_ref().expect("a firewall");
            let drop = std::sync::Arc::new(blocklist_drop());
            firewall.lock().expect("events").push(drop);
            let open = std::sync::Arc::new(openat());
            host.trace_events.lock().expect("events").push(open);
            loop {
                let frame = events.frame().await.expect("a frame");
                let heartbeat = frame.starts_with(": hb ");
                frames.push(frame);
                if heartbeat {
                    break;
                }
            }
        }
        let actual: Vec<Value> = frames.iter().map(|frame| parse_frame(frame)).collect();
        let expected = case.expected();
        let wanted: Vec<Value> = expected["frames"]
            .as_array()
            .expect("frames")
            .iter()
            .map(|frame| parse_frame(frame.as_str().expect("a frame")))
            .collect();
        assert_matches(&case.name, &Value::from(wanted), &as_fixture(actual.into()));
        let mut headers = events.head.headers.clone();
        headers.remove("date");
        headers.remove("transfer-encoding");
        assert_matches(&case.name, &expected["headers"], &headers);
        assert_eq!(
            events.head.status, expected["status"],
            "{}: status",
            case.name
        );
    }
}

#[test]
fn stream_channels() {
    #[derive(Deserialize)]
    struct Parts {
        firewall: bool,
        trace: bool,
    }
    let names = |channels: BTreeSet<Channel>| -> Vec<&str> {
        channels.into_iter().map(Channel::name).collect()
    };
    for case in load::<Vec<Case>>("stream_channels") {
        let channels = match &case.input {
            Value::String(list) => parse_channels(list),
            parts => {
                let parts: Parts = serde_json::from_value(parts.clone()).expect("the parts");
                default_channels(parts.firewall, parts.trace)
            }
        };
        case.check(&names(channels));
    }
}

#[tokio::test]
async fn listener() {
    #[derive(Deserialize)]
    struct Input {
        token: String,
        #[serde(flatten)]
        request: Request,
    }
    for case in load::<Vec<Case<Input>>>("listener") {
        let firewall = None::<FakeFirewall>;
        let mut api = api(firewall, None::<FakeTrace>, None);
        api.token = LocalToken::fixed(&case.input.token);
        let server = Server::start(api).await;
        let reply = send(&server, &case.input.request).await;
        // The Go cases were written from the token check alone, which names no server, and give the body as text.
        let mut golden = reply.golden();
        golden["headers"]
            .as_object_mut()
            .expect("headers")
            .remove("server");
        golden["body"] = reply.text().into();
        case.check(&golden);
    }
}

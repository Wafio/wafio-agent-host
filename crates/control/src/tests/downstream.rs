//! What the control plane sends, against the answers of the Go agent.

use std::time::Duration;

use serde_json::{Value, json};
use tokio::time::timeout;
use wafio_host_golden::{assert_matches, load};
use wafio_host_proto::agent::v1::{
    BundleUpdate, Ping, ServerMessage, Welcome, agent_message::Kind, server_message,
};
use wafio_host_trace_rules::{FilterState, ForwardFilter, StreamFilter};

use super::fakes::{Report, ack, agent, channel, lock, parts};
use crate::{BatchCounts, stream::Session};

pub(super) fn server_bundle(update: BundleUpdate) -> ServerMessage {
    ServerMessage {
        kind: Some(server_message::Kind::Bundle(update)),
    }
}

pub(super) fn command(command_id: &str, body: &str) -> ServerMessage {
    server_bundle(BundleUpdate {
        command_id: command_id.into(),
        bundle_json: body.into(),
        ..BundleUpdate::default()
    })
}

pub(super) fn welcome() -> ServerMessage {
    ServerMessage {
        kind: Some(server_message::Kind::Welcome(Welcome {
            agent_id: "agent-1".into(),
            heartbeat_seconds: 30,
            ..Welcome::default()
        })),
    }
}

#[tokio::test]
async fn downstream_messages() {
    for case in load::<Vec<Value>>("downstream_messages") {
        let name = case["name"].as_str().expect("name");
        let (source, sink) = parts();
        let agent = agent(&source, &sink, Report::default());
        for id in case["input"]["retained"].as_array().expect("retained") {
            let id = id.as_str().expect("id");
            agent.link.state().retention.add(
                id.into(),
                "{}".into(),
                BatchCounts {
                    events: 1,
                    ..BatchCounts::default()
                },
                tokio::time::Instant::now(),
            );
        }
        let (tx, mut rx) = channel();
        let session = Session::new(&agent, tx);
        let messages = case["input"]["messages"].as_array().expect("messages");
        let mut expected = case["expected"].clone();
        let mut results = Vec::new();
        for (at, message) in messages.iter().enumerate() {
            *lock(&sink.refusal) = message["apply_error"].as_str().map(String::from);
            if message["ack_send_fails"] == true {
                rx.close();
                // An ack that never left cannot be compared.
                expected[at].as_object_mut().expect("result").remove("ack");
            }
            let applied = lock(&sink.applied).len();
            let update = command(
                message["command_id"].as_str().expect("id"),
                message["bundle_json"].as_str().expect("body"),
            );
            let handled = session.handle(update).await;
            let kick = timeout(Duration::ZERO, session.kick.notified()).await;
            let delivery = agent.link.delivery();
            let mut result = json!({
                "applied": lock(&sink.applied).len() > applied,
                "ends_stream": handled.is_err(),
                "kick": kick.is_ok(),
                "pending_batches": delivery.pending_batches,
                "process_accepted_batches": delivery.accepted_batches,
            });
            if let Ok(sent) = rx.try_recv() {
                let sent = ack(sent);
                result["ack"] = json!({"command_id": sent.command_id, "ok": sent.ok});
                if !sent.error.is_empty() {
                    result["ack"]["error"] = sent.error.into();
                }
            }
            results.push(result);
        }
        assert_matches(name, &expected, &results);
    }
}

#[tokio::test]
async fn stream_commands_reach_the_sink() {
    let (source, sink) = parts();
    let agent = agent(&source, &sink, Report::default());
    let (tx, _rx) = channel();
    let session = Session::new(&agent, tx);
    for message in [
        command("trace:forward_filter", "{}"),
        command("trace:correlation", "{}"),
    ] {
        session.handle(message).await.expect("the stream stays");
    }
    assert_eq!(*lock(&sink.filters), [FilterState::Invalid]);
    assert_eq!(sink.chains.load(std::sync::atomic::Ordering::Relaxed), 1);
}

#[tokio::test]
async fn a_filter_given_before_never_lands_after_a_later_one() {
    let (source, sink) = parts();
    let agent = agent(&source, &sink, Report::default());
    let (release, held) = std::sync::mpsc::channel();
    *lock(&sink.held) = Some(held);
    let refused = ForwardFilter::parse(b"{}").expect_err("not a filter");
    // The caller gives up while the sink still works on it.
    let first = agent.set_filter(StreamFilter::Refused(refused));
    assert!(timeout(Duration::from_millis(20), first).await.is_err());
    let unblock = async {
        tokio::time::sleep(Duration::from_millis(20)).await;
        release.send(()).expect("held");
    };
    tokio::join!(agent.set_filter(StreamFilter::Off), unblock);
    assert_eq!(
        *lock(&sink.filters),
        [FilterState::Invalid, FilterState::Off]
    );
}

#[tokio::test]
async fn a_ping_is_answered() {
    let (source, sink) = parts();
    let agent = agent(&source, &sink, Report::default());
    let (tx, mut rx) = channel();
    let ping = ServerMessage {
        kind: Some(server_message::Kind::Ping(Ping::default())),
    };
    Session::new(&agent, tx)
        .handle(ping)
        .await
        .expect("the stream stays");
    let Some(Kind::Heartbeat(heartbeat)) = rx.try_recv().expect("an answer").kind else {
        panic!("a ping is answered with a heartbeat");
    };
    assert!(heartbeat.unix_time > 0);
    assert!(heartbeat.host_info_json.is_empty());
}

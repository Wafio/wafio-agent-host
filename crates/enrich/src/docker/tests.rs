use std::{collections::HashMap, sync::Arc};

use serde_json::json;
use tokio::sync::mpsc::unbounded_channel;
use wafio_host_golden::{Case, load};

use super::*;
use crate::testing::{
    Fixed, ID_A, ID_B, Reply, Routes, Server, fixed, unix_server, view, without_labels,
};

fn serve(responses: HashMap<String, Fixed>) -> (tempfile::TempDir, std::path::PathBuf, Server) {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("docker.sock");
    let server = unix_server(&socket, fixed(responses));
    (dir, socket, server)
}

#[tokio::test]
async fn list_matches_the_golden_file() {
    for case in load::<Vec<Case<HashMap<String, Fixed>>>>("docker_list") {
        let (_dir, socket, _server) = serve(case.input.clone());
        let listed = list(&socket).await;
        let failed = listed.is_err();
        let containers: Vec<_> = listed
            .unwrap_or_default()
            .iter()
            .map(|c| {
                view(
                    &c.id,
                    [&c.name, &c.image],
                    c.privileged,
                    [&c.pod, &c.namespace],
                )
            })
            .collect();
        let mut expected = case.expected().clone();
        for container in expected["containers"].as_array_mut().unwrap() {
            *container = without_labels(container.take());
        }
        wafio_host_golden::assert_matches(
            &case.name,
            &expected,
            &json!({ "failed": failed, "containers": containers }),
        );
    }
}

fn one_route(path: &str, status: u16, body: String) -> HashMap<String, Fixed> {
    HashMap::from([(path.to_owned(), Fixed { status, body })])
}

#[tokio::test]
async fn nulls_from_the_runtime_read_as_nothing() {
    let (_dir, socket, _server) = serve(one_route("/containers/json", 200, "null".into()));
    assert!(list(&socket).await.unwrap().is_empty());

    let inspected = r#"{"Name":null,"Config":{"Labels":null},"HostConfig":null,"State":null}"#;
    let path = format!("/containers/{ID_B}/json");
    let (_dir, socket, _server) = serve(one_route(&path, 200, inspected.into()));
    let description = inspect(&socket, ID_B).await.unwrap();
    assert_eq!((description.pid, description.pod.as_str()), (0, ""));
}

#[tokio::test]
async fn an_answer_over_the_limit_is_refused() {
    let body = format!("[{}]", " ".repeat(MAX_LIST));
    let (_dir, socket, _server) = serve(one_route("/containers/json", 200, body));
    assert!(matches!(
        list(&socket).await,
        Err(Error::TooLarge(MAX_LIST))
    ));

    let path = format!("/containers/{ID_A}/json");
    let body = " ".repeat(MAX_INSPECT + 1);
    let (_dir, socket, _server) = serve(one_route(&path, 200, body));
    assert!(matches!(
        inspect(&socket, ID_A).await,
        Err(Error::TooLarge(MAX_INSPECT))
    ));
}

#[tokio::test]
async fn an_id_that_is_no_id_never_reaches_a_path() {
    let (_dir, socket, server) = serve(HashMap::new());
    let long = "a".repeat(129);
    for id in [
        "c3c3",
        "../../../etc/passwd",
        "0123456789 ab",
        long.as_str(),
    ] {
        assert!(matches!(inspect(&socket, id).await, Err(Error::Id)), "{id}");
    }
    assert!(server.requests().is_empty());
}

#[tokio::test]
async fn one_inspect_that_never_answers_costs_only_its_own_details() {
    let list_body = format!(r#"[{{"Id":"{ID_A}"}},{{"Id":"{ID_B}"}}]"#);
    let hung = format!("/containers/{ID_A}/json");
    let routes: Routes = Arc::new(move |path| match path {
        "/containers/json" => Reply::Answer(200, list_body.clone()),
        path if path == hung => Reply::Hang,
        _ => Reply::Answer(200, r#"{"HostConfig":{"Privileged":true}}"#.into()),
    });
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("docker.sock");
    let _server = unix_server(&socket, routes);
    tokio::time::pause();
    let listed = list(&socket).await.unwrap();
    let privileged: Vec<_> = listed.iter().map(|c| c.privileged).collect();
    assert_eq!(privileged, [false, true]);
}

/// A runtime whose event stream the test writes.
async fn streaming() -> (Events, tokio::sync::mpsc::UnboundedSender<String>, Server) {
    let (sender, receiver) = unbounded_channel();
    let receiver = std::sync::Mutex::new(Some(receiver));
    let routes: Routes = Arc::new(move |_| Reply::Stream(receiver.lock().unwrap().take().unwrap()));
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("docker.sock");
    let server = unix_server(&socket, routes);
    (subscribe(&socket).await.unwrap(), sender, server)
}

#[tokio::test]
async fn events_are_read_across_any_split() {
    let (mut events, sender, _server) = streaming().await;
    let writer = async {
        for piece in [
            r#"{"Action":"sta"#,
            r#"rt","Actor":{"ID":"abc123","Attributes":{}}}{"Action":"die","Actor":null}"#,
            "\n\n",
            r#"{"Action":"#,
        ] {
            sender.send(piece.into()).unwrap();
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        drop(sender);
    };
    let reader = async {
        let start = events.next().await.unwrap().unwrap();
        assert_eq!(
            (start.action.as_str(), start.actor.id.as_str()),
            ("start", "abc123")
        );
        let die = events.next().await.unwrap().unwrap();
        assert_eq!((die.action.as_str(), die.actor.id.as_str()), ("die", ""));
        // The stream ends inside an object.
        assert!(events.next().await.unwrap().is_none());
    };
    tokio::join!(writer, reader);
}

#[tokio::test]
async fn an_event_stream_that_is_not_events_ends_with_an_error() {
    let (mut events, sender, _server) = streaming().await;
    sender.send("<html>".into()).unwrap();
    assert!(matches!(events.next().await, Err(Error::Json(_))));

    let (mut events, sender, _server) = streaming().await;
    sender
        .send(format!(r#"{{"Action":"{}"#, "a".repeat(MAX_EVENT)))
        .unwrap();
    assert!(matches!(
        events.next().await,
        Err(Error::TooLarge(MAX_EVENT))
    ));
}

#[tokio::test]
async fn inspects_that_never_answer_are_given_up_on_after_the_budget() {
    let ids: Vec<_> = (0..20).map(|n| format!(r#"{{"Id":"{n:012}"}}"#)).collect();
    let list_body = format!("[{}]", ids.join(","));
    let routes: Routes = Arc::new(move |path| match path {
        "/containers/json" => Reply::Answer(200, list_body.clone()),
        _ => Reply::Hang,
    });
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("docker.sock");
    let server = unix_server(&socket, routes);
    tokio::time::pause();
    let started = Instant::now();
    assert_eq!(list(&socket).await.unwrap().len(), 20);
    assert!(started.elapsed() < INSPECT_BUDGET + 2 * REQUEST_TIMEOUT);
    assert!(server.requests().len() < 10);
}

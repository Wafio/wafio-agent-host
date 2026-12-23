use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use serde::Deserialize;
use serde_json::{Value, json};
use wafio_host_golden::{Case, assert_matches, load};
use wafio_host_model::trace::{ContainerInfo, EventRecord, TraceEvent};

use super::*;
use crate::{
    Containers,
    cgroup::Identity,
    index::{Container, Index},
    testing::{Fixed, ID_A, ID_B, Reply, Routes, tls_server, until},
};

fn answering(fixed: Fixed) -> Routes {
    Arc::new(move |path| match path {
        "/api/v1/pods" => Reply::Answer(fixed.status, fixed.body.clone()),
        _ => Reply::Answer(404, String::new()),
    })
}

#[tokio::test]
async fn pod_lookup_matches_the_golden_file() {
    #[derive(Deserialize)]
    struct Input {
        first: Fixed,
        then: Option<Fixed>,
        lookups: Vec<String>,
    }
    for case in load::<Vec<Case<Input>>>("pod_lookup") {
        let dir = tempfile::tempdir().unwrap();
        let mut pods = Pods::new();
        let mut failed = Vec::new();
        for fixed in [Some(case.input.first.clone()), case.input.then.clone()]
            .into_iter()
            .flatten()
        {
            let (_server, api) = tls_server(dir.path(), answering(fixed)).await;
            let listed = list(&api).await;
            failed.push(listed.is_err());
            if let Ok(listed) = listed {
                pods = listed;
            }
        }
        let found: Vec<_> = case
            .input
            .lookups
            .iter()
            .map(|id| {
                let pod = find(&pods, id);
                let text = |of: fn(&Pod) -> &str| pod.map_or("", of);
                json!({
                    "found": pod.is_some(),
                    "pod": text(|p| &p.name),
                    "namespace": text(|p| &p.namespace),
                    "service_account": text(|p| &p.service_account),
                })
            })
            .collect();
        // The uid of a pod goes nowhere and is not kept.
        let mut expected = case.expected().clone();
        for pod in expected["pods"].as_array_mut().unwrap() {
            pod.as_object_mut().unwrap().remove("uid");
        }
        assert_matches(
            &case.name,
            &expected,
            &json!({ "failed": failed, "pods": found }),
        );
    }
}

/// The fields an event gains from its container, in their wire form.
fn gained(info: &ContainerInfo) -> serde_json::Map<String, Value> {
    let event = TraceEvent::default();
    let bare = serde_json::to_value(&event).unwrap();
    let record = EventRecord {
        event: &event,
        container: Some(info),
    };
    let Value::Object(mut fields) = serde_json::to_value(record).unwrap() else {
        panic!("an event is an object");
    };
    fields.retain(|key, _| bare.get(key).is_none());
    fields
}

#[test]
fn container_fields_match_the_golden_file() {
    #[derive(Deserialize)]
    struct Input {
        pod_list: String,
        container: Option<Listed>,
        event: serde_json::Map<String, Value>,
    }
    #[derive(Deserialize)]
    struct Listed {
        id: String,
        image: String,
        name: String,
        privileged: bool,
        k8s_pod: String,
        k8s_namespace: String,
    }
    for case in load::<Vec<Case<Input>>>("container_fields") {
        let pods = parse(case.input.pod_list.as_bytes()).unwrap().0;
        let container = case.input.container.as_ref().map(|c| Container {
            id: c.id.as_str().into(),
            info: ContainerInfo {
                id: c.id[..12].into(),
                image: c.image.as_str().into(),
                name: c.name.as_str().into(),
                privileged: c.privileged,
                pod: c.k8s_pod.as_str().into(),
                namespace: c.k8s_namespace.as_str().into(),
                service_account: "".into(),
            },
            cgroup: Identity {
                root: None,
                init: Some(77),
            },
        });
        // The pod list may come before the container or after it.
        for pods_first in [true, false] {
            let mut index = Index::default();
            if pods_first {
                index.set_pods(pods.clone());
            }
            if let Some(container) = &container {
                index.add(container.clone(), Vec::new());
            }
            if !pods_first {
                index.set_pods(pods.clone());
            }
            let mut event = case.input.event.clone();
            for (key, value) in index
                .lookup(77)
                .map(|info| gained(info))
                .unwrap_or_default()
            {
                // An event has no service account before this, so only the recorded input can hold one.
                event.entry(key).or_insert(value);
            }
            case.check(&event);
        }
    }
}

#[tokio::test]
async fn the_token_is_sent_and_read_again_for_each_list() {
    let dir = tempfile::tempdir().unwrap();
    let (server, api) = tls_server(dir.path(), Arc::new(|_| Reply::Answer(200, "{}".into()))).await;
    list(&api).await.unwrap();
    std::fs::write(&api.token, "rotated").unwrap();
    list(&api).await.unwrap();
    let requests = server.requests();
    assert!(requests[0].contains("authorization: Bearer test-token\r\n"));
    assert!(requests[1].contains("authorization: Bearer rotated\r\n"));
}

#[tokio::test]
async fn a_server_the_ca_does_not_name_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let other = tempfile::tempdir().unwrap();
    let ok: Routes = Arc::new(|_| Reply::Answer(200, "{}".into()));
    let (server, mut api) = tls_server(dir.path(), ok.clone()).await;
    let (_other, stranger) = tls_server(other.path(), ok).await;
    api.ca = stranger.ca;
    assert!(list(&api).await.is_err());
    assert!(server.requests().is_empty(), "the token stays here");
}

#[tokio::test]
async fn a_list_over_the_limit_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let body = " ".repeat(MAX_PAGE + 1);
    let routes: Routes = Arc::new(move |_| Reply::Answer(200, body.clone()));
    let (_server, api) = tls_server(dir.path(), routes).await;
    assert!(matches!(list(&api).await, Err(Error::TooLarge(MAX_PAGE))));
}

#[tokio::test]
async fn a_list_in_pages_is_followed_to_its_end() {
    let page = |name: &str, id: &str, next: &str| {
        let status =
            json!({ "containerStatuses": [{ "containerID": format!("containerd://{id}") }] });
        let item = json!({ "metadata": { "name": name }, "status": status });
        json!({ "metadata": { "continue": next }, "items": [item] }).to_string()
    };
    // Served from the back.
    let pages = Mutex::new(vec![
        page("second", ID_B, ""),
        page("first", ID_A, "a+b&c="),
    ]);
    let routes: Routes =
        Arc::new(move |_| Reply::Answer(200, pages.lock().unwrap().pop().unwrap()));
    let dir = tempfile::tempdir().unwrap();
    let (server, api) = tls_server(dir.path(), routes).await;
    let pods = list(&api).await.unwrap();
    for (id, name) in [(ID_A, "first"), (ID_B, "second")] {
        assert_eq!(&*find(&pods, id).unwrap().name, name);
    }
    let requests = server.requests();
    assert!(requests[0].starts_with("GET /api/v1/pods?limit=500 "));
    assert!(requests[1].starts_with("GET /api/v1/pods?limit=500&continue=a%2Bb%26c%3D "));
}

#[tokio::test]
async fn pods_are_listed_once_and_then_after_a_pause() {
    let dir = tempfile::tempdir().unwrap();
    let body = json!({ "items": [{
        "metadata": { "name": "web-abc", "namespace": "prod" },
        "status": { "containerStatuses": [{ "containerID": format!("containerd://{ID_A}") }] },
    }] });
    let routes: Routes = Arc::new(move |_| Reply::Answer(200, body.to_string()));
    let (server, api) = tls_server(dir.path(), routes).await;
    let containers = Containers::over(dir.path().into(), dir.path().into());
    let shared = containers.shared.clone();
    shared.add(crate::docker::Description {
        id: ID_A.into(),
        ..Default::default()
    });
    let watcher = tokio::spawn({
        let shared = shared.clone();
        async move { watch(&shared, &api).await }
    });
    until("the pod of the container", || {
        let index = shared.read();
        index
            .get(&ID_A[..12])
            .is_some_and(|(_, info)| &*info.pod == "web-abc")
    })
    .await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(server.requests().len(), 1);
    watcher.abort();
}

#[tokio::test]
async fn outside_a_cluster_the_watcher_returns() {
    let dir = tempfile::tempdir().unwrap();
    let api = KubernetesApi {
        host: String::new(),
        port: String::new(),
        token: dir.path().join("token"),
        ca: dir.path().join("ca.crt"),
    };
    let containers = Containers::over(dir.path().into(), dir.path().into());
    watch(&containers.shared, &api).await;
    std::fs::write(&api.token, "t").unwrap();
    std::fs::write(&api.ca, "no certificate").unwrap();
    watch(&containers.shared, &api).await;
}

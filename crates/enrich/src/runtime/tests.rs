use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::mpsc::{UnboundedSender, unbounded_channel};
use wafio_host_golden::{Case, load};

use super::*;
use crate::{
    Containers, Placement, SocketList,
    testing::{
        Fixed, ID_A, ID_B, Reply, Routes, Server, fixed, inode, mkdirs, unix_server, until, view,
        without_labels,
    },
};

fn containers(dir: &Path) -> Containers {
    Containers::over(dir.into(), dir.into())
}

#[tokio::test]
async fn events_match_the_golden_file() {
    #[derive(Deserialize)]
    struct Input {
        responses: HashMap<String, Fixed>,
    }
    const ID: &str = "c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3";
    for case in load::<Vec<Case<Input>>>("docker_events") {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("docker.sock");
        let _server = unix_server(&socket, fixed(case.input.responses.clone()));
        let containers = containers(dir.path());
        let mut events = docker::subscribe(&socket).await.unwrap();
        while let Some(event) = events.next().await.unwrap() {
            apply(&containers.shared, &socket, &event).await;
        }
        let index = containers.shared.read();
        let found = index.get(&ID[..12]).map_or(Value::Null, |(c, info)| {
            view(
                &c.id,
                [&info.name, &info.image],
                info.privileged,
                [&info.pod, &info.namespace],
            )
        });
        let expected = without_labels(case.expected().clone());
        wafio_host_golden::assert_matches(&case.name, &expected, &found);
    }
}

/// A runtime with the containers of `listed`, whose events the test writes.
struct Runtime {
    server: Server,
    events: UnboundedSender<String>,
}

fn runtime(socket: &Path, listed: Arc<Mutex<String>>) -> Runtime {
    let (events, receiver) = unbounded_channel();
    let receiver = Mutex::new(Some(receiver));
    let routes: Routes = Arc::new(move |path| {
        match path {
        "/events" => match receiver.lock().unwrap().take() {
            Some(receiver) => Reply::Stream(receiver),
            None => Reply::Answer(503, String::new()),
        },
        "/containers/json" => Reply::Answer(200, listed.lock().unwrap().clone()),
        _ => Reply::Answer(
            200,
            r#"{"Name":"/evil","Config":{"Image":"crypto-miner:latest","Labels":{}},"HostConfig":{"Privileged":true},"State":{"Pid":4242}}"#.into(),
        ),
    }
    });
    Runtime {
        server: unix_server(socket, routes),
        events,
    }
}

fn follow_in_background(
    containers: &Containers,
    sockets: Vec<PathBuf>,
) -> tokio::task::JoinHandle<()> {
    let shared = containers.shared.clone();
    tokio::spawn(async move { follow(&shared, &sockets).await })
}

fn known(containers: &Containers, id: &str) -> bool {
    containers.shared.read().get(&id[..12]).is_some()
}

fn listing(id: &str) -> Arc<Mutex<String>> {
    Arc::new(Mutex::new(json!([{ "Id": id }]).to_string()))
}

/// Moves the clock on once the timers of the code under test are set, then lets it run again, so that no timeout of a
/// real socket fires early.
async fn skip(time: Duration) {
    tokio::time::sleep(Duration::from_millis(50)).await;
    tokio::time::pause();
    tokio::time::advance(time).await;
    tokio::time::resume();
}

#[tokio::test]
async fn a_start_event_adds_the_container_and_a_destroy_removes_it() {
    const ID: &str = "abcdef1234567890";
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("docker.sock");
    let runtime = runtime(&socket, Arc::new(Mutex::new("[]".into())));
    let containers = containers(dir.path());
    let follower = follow_in_background(&containers, vec![socket]);

    let event = |action| format!(r#"{{"Action":"{action}","Actor":{{"ID":"{ID}"}}}}"#);
    runtime.events.send(event("start")).unwrap();
    until("the container is added", || known(&containers, ID)).await;
    {
        let index = containers.shared.read();
        let (_, info) = index.get(&ID[..12]).unwrap();
        assert_eq!(
            (&*info.image, &*info.name, info.privileged),
            ("crypto-miner:latest", "evil", true)
        );
    }
    runtime.events.send(event("destroy")).unwrap();
    until("the container is removed", || !known(&containers, ID)).await;
    follower.abort();
}

#[tokio::test]
async fn a_restarted_runtime_is_listed_again_and_the_known_containers_stay_meanwhile() {
    const ID_C: &str = "c3c3c3c3c3c3c3c3";
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("docker.sock");
    let listed = Arc::new(Mutex::new(json!([{ "Id": ID_A }]).to_string()));
    let first = runtime(&socket, listed.clone());
    let containers = containers(dir.path());
    let follower = follow_in_background(&containers, vec![socket.clone()]);
    until("the first list", || known(&containers, ID_A)).await;

    drop(first);
    std::fs::remove_file(&socket).unwrap();
    tokio::time::sleep(MIN_BACKOFF + Duration::from_millis(100)).await;
    assert!(known(&containers, ID_A), "no list, no change");

    *listed.lock().unwrap() = json!([{ "Id": ID_C }]).to_string();
    let _second = runtime(&socket, listed);
    until("the list of the new runtime", || known(&containers, ID_C)).await;
    assert!(!known(&containers, ID_A));
    follower.abort();
}

#[tokio::test]
async fn a_runtime_that_hangs_holds_no_lookup_and_the_next_socket_is_used() {
    let dir = tempfile::tempdir().unwrap();
    let hung = dir.path().join("hung.sock");
    let good = dir.path().join("good.sock");
    let silent = unix_server(&hung, Arc::new(|_| Reply::Hang));
    let listed = json!([{ "Id": ID_A }]).to_string();
    let _runtime = runtime(&good, Arc::new(Mutex::new(listed)));
    let containers = containers(dir.path());
    tokio::time::pause();
    let started = Instant::now();
    let follower = follow_in_background(&containers, vec![hung, good]);
    assert_eq!(containers.lookup(1), None);
    until("the second socket", || known(&containers, ID_A)).await;
    assert!(started.elapsed() >= Duration::from_secs(10));
    assert!(!silent.requests().is_empty());
    follower.abort();
}

/// From the runtime's list to a lookup by the cgroup of the init process.
#[tokio::test]
async fn a_started_agent_attributes_the_cgroup_of_a_listed_container() {
    let dir = tempfile::tempdir().unwrap();
    let scope = format!("/system.slice/docker-{ID_A}.scope");
    let worker = format!("{scope}/worker");
    mkdirs(dir.path(), &[worker.as_str(), "/4242"]);
    std::fs::write(dir.path().join("4242/cgroup"), format!("0::{scope}\n")).unwrap();
    let socket = dir.path().join("docker.sock");
    let listed = json!([{ "Id": ID_A, "Names": ["/web"] }]).to_string();
    let _runtime = runtime(&socket, Arc::new(Mutex::new(listed)));
    let containers = containers(dir.path());
    let follower = follow_in_background(&containers, vec![socket]);
    until("the list", || known(&containers, ID_A)).await;
    for cgroup in [&scope, &worker] {
        let info = containers.lookup(inode(dir.path(), cgroup)).unwrap();
        assert_eq!((&*info.id, &*info.name), (&ID_A[..12], "web"));
    }
    follower.abort();
}

#[tokio::test]
async fn a_container_only_the_periodic_list_reports_becomes_known() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("docker.sock");
    let listed = Arc::new(Mutex::new("[]".to_owned()));
    let runtime = runtime(&socket, listed.clone());
    let containers = containers(dir.path());
    let follower = follow_in_background(&containers, vec![socket]);
    until("the subscription and the first list", || {
        runtime.server.requests().len() == 2
    })
    .await;
    *listed.lock().unwrap() = json!([{ "Id": ID_A }]).to_string();
    skip(RECONCILE_INTERVAL).await;
    until("the next list", || known(&containers, ID_A)).await;
    follower.abort();
}

#[tokio::test]
async fn an_earlier_socket_takes_over_once_it_answers() {
    let dir = tempfile::tempdir().unwrap();
    let docker = dir.path().join("docker.sock");
    let podman = dir.path().join("podman.sock");
    let _podman = runtime(&podman, listing(ID_B));
    let containers = containers(dir.path());
    let follower = follow_in_background(&containers, vec![docker.clone(), podman]);
    until("the second socket", || known(&containers, ID_B)).await;

    let _docker = runtime(&docker, listing(ID_A));
    skip(RECONCILE_INTERVAL).await;
    until("the first socket", || known(&containers, ID_A)).await;
    assert!(!known(&containers, ID_B));
    follower.abort();
}

#[tokio::test]
async fn a_list_whose_inspect_hangs_keeps_what_was_known() {
    let dir = tempfile::tempdir().unwrap();
    let scope = format!("/system.slice/docker-{ID_A}.scope");
    let worker = format!("{scope}/worker");
    mkdirs(dir.path(), &[worker.as_str(), "/4242"]);
    std::fs::write(dir.path().join("4242/cgroup"), format!("0::{scope}\n")).unwrap();
    let hang = Arc::new(AtomicBool::new(false));
    let hung = hang.clone();
    let listed = json!([{ "Id": ID_A }]).to_string();
    let routes: Routes = Arc::new(move |path| match path {
        "/containers/json" => Reply::Answer(200, listed.clone()),
        _ if hung.load(Ordering::Relaxed) => Reply::Hang,
        _ => Reply::Answer(
            200,
            r#"{"HostConfig":{"Privileged":true},"State":{"Pid":4242}}"#.into(),
        ),
    });
    let socket = dir.path().join("docker.sock");
    let _server = unix_server(&socket, routes);
    let containers = containers(dir.path());
    containers
        .shared
        .replace(docker::list(&socket).await.unwrap());

    hang.store(true, Ordering::Relaxed);
    tokio::time::pause();
    containers
        .shared
        .replace(docker::list(&socket).await.unwrap());
    for cgroup in [&scope, &worker] {
        let info = containers.lookup(inode(dir.path(), cgroup)).unwrap();
        assert!(info.privileged, "{cgroup}");
    }
}

#[tokio::test(start_paused = true)]
async fn after_a_first_round_without_a_runtime_every_process_is_the_hosts() {
    let dir = tempfile::tempdir().unwrap();
    for sockets in [vec![], vec![dir.path().join("absent.sock")]] {
        let containers = containers(dir.path());
        assert!(matches!(containers.place(7, 1), Placement::Unknown));
        let follower = follow_in_background(&containers, sockets);
        until("the first round", || {
            matches!(containers.place(7, 1), Placement::Host)
        })
        .await;
        follower.abort();
    }
}

#[tokio::test]
async fn without_a_socket_there_is_nothing_to_do() {
    let (containers, maintain) = Containers::start(SocketList::default());
    assert!(
        tokio::time::timeout(Duration::from_millis(20), maintain)
            .await
            .is_err()
    );
    assert_eq!(containers.lookup(7), None);
}

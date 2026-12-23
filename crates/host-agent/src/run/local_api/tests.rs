use super::*;

fn settings(address: &str) -> LocalApi {
    LocalApi {
        address: address.into(),
        token_file: "/nonexistent/host-agent.token".into(),
        token_group: None,
        jail_token_group: None,
    }
}

#[tokio::test]
async fn an_address_without_a_host_is_every_address() {
    let bound = bind(settings(":0")).await.unwrap();
    assert!(bound.listener.local_addr().unwrap().ip().is_unspecified());
    let named = bind(settings("localhost:0")).await.unwrap();
    assert!(named.listener.local_addr().unwrap().ip().is_loopback());
}

#[tokio::test]
async fn an_address_in_use_and_a_bad_one_end_the_start() {
    let first = bind(settings("127.0.0.1:0")).await.unwrap();
    let taken = first.listener.local_addr().unwrap().to_string();
    let error = bind(settings(&taken)).await.err().unwrap();
    let text = format!("{error:#}");
    assert!(text.starts_with(&format!("listen tcp {taken}: ")), "{text}");
    assert!(text.contains("Address already in use"), "{text}");
    for bad in [":port", "127.0.0.1"] {
        assert!(bind(settings(bad)).await.is_err(), "{bad}");
    }
}

#[test]
fn either_group_brings_the_jail_token() {
    let dir = tempfile::tempdir().unwrap();
    let jail = dir.path().join("host-agent-jail.token");
    for (token_group, jail_token_group) in [(None, None), (Some("x"), None), (None, Some("x"))] {
        let _ = std::fs::remove_file(&jail);
        let api = LocalApi {
            token_file: dir.path().join("host-agent.token"),
            token_group: token_group.map(str::to_owned),
            jail_token_group: jail_token_group.map(str::to_owned),
            ..settings("127.0.0.1:0")
        };
        let wanted = token_group.or(jail_token_group).is_some();
        assert_eq!(publish(&api).1.is_some(), wanted);
        assert_eq!(jail.exists(), wanted);
    }
}

#[test]
fn the_tokens_are_written_off_the_async_workers() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(1)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let (release, held) = std::sync::mpsc::channel::<()>();
        let busy = spawn_blocking(move || held.recv());
        let dir = tempfile::tempdir().unwrap();
        let token_file = dir.path().join("host-agent.token");
        let api = LocalApi {
            token_file: token_file.clone(),
            ..settings("127.0.0.1:0")
        };
        let api = bind(api).await.unwrap();
        let stop = CancellationToken::new();
        let parts = Parts::default();
        let mut serving = std::pin::pin!(serve(api, &parts, stop.clone()));
        tokio::select! {
            biased;
            _ = &mut serving => panic!("written on an async worker"),
            () = tokio::task::yield_now() => {}
        }
        release.send(()).unwrap();
        let serving = serving.await.unwrap();
        assert!(token_file.exists());
        stop.cancel();
        serving.await.unwrap().unwrap();
        busy.await.unwrap().unwrap();
    });
}

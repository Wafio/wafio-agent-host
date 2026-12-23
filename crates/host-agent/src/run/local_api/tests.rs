use super::*;

fn settings(address: &str) -> LocalApi {
    LocalApi {
        address: address.into(),
        token_file: "/nonexistent/host-agent.token".into(),
        token_group: None,
        jail_token: None,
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

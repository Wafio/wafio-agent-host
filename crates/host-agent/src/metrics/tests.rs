use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use super::*;

async fn ask(address: std::net::SocketAddr, request: &str) -> String {
    let mut socket = tokio::net::TcpStream::connect(address).await.unwrap();
    let head = format!("{request} HTTP/1.1\r\nhost: x\r\n\r\n");
    socket.write_all(head.as_bytes()).await.unwrap();
    let mut answer = String::new();
    socket.read_to_string(&mut answer).await.unwrap();
    answer
}

#[tokio::test]
async fn a_scrape_gives_the_families_of_the_go_agent() {
    let listener = listen("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let stop = CancellationToken::new();
    let serving = tokio::spawn(serve(
        listener,
        Link::default(),
        Instant::now(),
        stop.clone(),
    ));

    let answer = ask(address, "GET /metrics").await;
    assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
    assert!(answer.contains(&format!("content-type: {CONTENT_TYPE}\r\n")));
    assert!(answer.contains("cache-control: no-store\r\n"));
    let body = answer.split_once("\r\n\r\n").unwrap().1;
    let names: Vec<_> = body
        .lines()
        .filter_map(|line| line.strip_prefix("# TYPE "))
        .collect();
    assert_eq!(
        names,
        [
            "wafio_agent_goroutines gauge",
            "wafio_agent_uptime_seconds gauge",
            "wafio_host_telemetry_dropped counter",
            "wafio_host_telemetry_pending gauge",
            "wafio_host_telemetry_send_failures counter",
        ]
    );
    for sample in [
        "wafio_host_telemetry_dropped_total{unit=\"events\"} 0\n",
        "wafio_host_telemetry_pending{unit=\"bytes\"} 0\n",
        "wafio_host_telemetry_send_failures_total 0\n",
    ] {
        assert!(body.contains(sample), "{body}");
    }
    assert!(body.ends_with("# EOF\n"));

    assert!(
        ask(address, "POST /metrics")
            .await
            .contains("allow: GET, HEAD\r\n")
    );
    assert!(ask(address, "GET /").await.starts_with("HTTP/1.1 404 "));
    assert!(ask(address, "HEAD /metrics").await.ends_with("\r\n\r\n"));
    stop.cancel();
    serving.await.unwrap();
}

#[test]
fn only_a_loopback_literal_with_a_port_is_bound() {
    for allowed in [
        "127.0.0.1:9100",
        "[::1]:9100",
        "127.1.2.3:1",
        "[::ffff:127.0.0.1]:1",
    ] {
        check_address(allowed).unwrap();
    }
    for (address, why) in [
        ("[::1]", "missing port in address"),
        ("[::1:9100", "missing ']' in address"),
        ("[::1]x:9100", "missing port in address"),
        ("[::1]:x:9100", "too many colons in address"),
        ("10.0.0.1:9100", "must bind a loopback IP literal"),
        (":9100", "must bind a loopback IP literal"),
    ] {
        let error = check_address(address).unwrap_err().to_string();
        assert!(error.contains(why), "{address}: {error}");
    }
}

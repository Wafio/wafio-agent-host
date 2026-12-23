//! Runs of the agent with parts over maps in memory.

use std::{
    any::Any,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::TcpStream,
    task::JoinHandle,
};
use wafio_host_bundle::LastGoodPaths;
use wafio_host_control::{Link, StreamSettings, TlsFiles};
use wafio_host_firewall::Firewall;

use super::*;
use crate::{
    adapters::{DataFiles, Tracing, fakes},
    settings::LocalApi,
};
use part::{Started, Starter, Work};

type Log = Arc<Mutex<Vec<&'static str>>>;

/// Notes its stop.
struct FakeWork {
    log: Log,
    stopped: &'static str,
    failed: Arc<AtomicBool>,
    _held: Option<Box<dyn Any + Send>>,
}

impl Work for FakeWork {
    fn failed(&self) -> bool {
        self.failed.load(Ordering::Relaxed)
    }

    fn stop(self: Box<Self>) -> anyhow::Result<()> {
        self.log.lock().unwrap().push(self.stopped);
        Ok(())
    }
}

struct Agent {
    dir: TempDir,
    log: Log,
    reader_failed: Arc<AtomicBool>,
    stop: CancellationToken,
}

/// An agent that runs, and the address of its local API.
struct Live {
    run: JoinHandle<anyhow::Result<()>>,
    address: SocketAddr,
}

impl Agent {
    fn new() -> Self {
        Self {
            dir: tempfile::tempdir().unwrap(),
            log: Log::default(),
            reader_failed: Arc::default(),
            stop: CancellationToken::new(),
        }
    }

    fn work(&self, stopped: &'static str, held: Option<Box<dyn Any + Send>>) -> Box<dyn Work> {
        Box::new(FakeWork {
            log: Arc::clone(&self.log),
            stopped,
            failed: Arc::clone(&self.reader_failed),
            _held: held,
        })
    }

    fn firewall(&self, firewall: Firewall) -> Option<Starter<Firewall>> {
        let work = self.work("firewall stopped", None);
        let log = Arc::clone(&self.log);
        Some(Box::new(move || {
            log.lock().unwrap().push("firewall started");
            Ok(Started {
                part: firewall,
                work,
            })
        }))
    }

    fn tracing(&self) -> Option<Starter<Tracing>> {
        let (part, refresh) = fakes::tracing();
        let work = self.work("tracing stopped", Some(Box::new(refresh)));
        let log = Arc::clone(&self.log);
        Some(Box::new(move || {
            log.lock().unwrap().push("tracing started");
            Ok(Started { part, work })
        }))
    }

    fn state_file(&self) -> PathBuf {
        self.dir.path().join("firewall-last-good.json")
    }

    fn token_file(&self) -> PathBuf {
        self.dir.path().join("host-agent.token")
    }

    fn launch(
        &self,
        firewall: Option<Starter<Firewall>>,
        tracing: Option<Starter<Tracing>>,
    ) -> Launch {
        Launch {
            firewall,
            tracing,
            last_good: LastGoodPaths {
                state: self.state_file(),
                fallback: None,
                shared: None,
            },
            control: None,
            control_plane: Box::pin(async { Vec::new() }),
            data: DataFiles {
                dir: self.dir.path().into(),
                configured: Default::default(),
            },
            link: Link::default(),
            local_api: None,
        }
    }

    /// Runs `launch` with a local API that writes its token to `token_file`.
    async fn run(&self, mut launch: Launch, token_file: &Path) -> Live {
        let bound = local_api::bind(LocalApi {
            address: "127.0.0.1:0".into(),
            token_file: token_file.into(),
            token_group: None,
            jail_token_group: None,
        });
        let bound = bound.await.unwrap();
        let address = bound.address();
        launch.local_api = Some(bound);
        Live {
            run: tokio::spawn(run_parts(launch, self.stop.clone())),
            address,
        }
    }

    fn log(&self) -> Vec<&'static str> {
        self.log.lock().unwrap().clone()
    }
}

/// The status of a GET, with the token when one is given.
async fn get(address: SocketAddr, path: &str, token: Option<&str>) -> u16 {
    let mut stream = TcpStream::connect(address).await.unwrap();
    let authorization = token.map_or_else(String::new, |token| {
        format!("Authorization: Bearer {token}\r\n")
    });
    let request =
        format!("GET {path} HTTP/1.1\r\nHost: agent\r\nConnection: close\r\n{authorization}\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).await.unwrap();
    answer.split(' ').nth(1).unwrap().parse().unwrap()
}

fn broken<T>() -> Option<Starter<T>> {
    Some(Box::new(|| Err(anyhow!("the kernel has no BTF"))))
}

#[tokio::test(flavor = "multi_thread")]
async fn a_part_that_cannot_start_leaves_the_others_running() {
    for (firewall, tracing) in [(true, true), (true, false), (false, true), (false, false)] {
        let agent = Agent::new();
        let launch = agent.launch(
            if firewall {
                agent.firewall(fakes::firewall())
            } else {
                broken()
            },
            if tracing { agent.tracing() } else { broken() },
        );
        let live = agent.run(launch, &agent.token_file()).await;
        assert_eq!(get(live.address, "/healthz", None).await, 200);
        let token = std::fs::read_to_string(agent.token_file()).unwrap();
        let token = Some(token.trim());
        let answer = |runs| if runs { 200 } else { 503 };
        assert_eq!(
            get(live.address, "/api/ebpf/config", token).await,
            answer(firewall)
        );
        assert_eq!(
            get(live.address, "/api/ebpf/trace/status", token).await,
            answer(tracing)
        );
        assert_eq!(get(live.address, "/api/ebpf/status", None).await, 401);

        agent.stop.cancel();
        live.run.await.unwrap().unwrap();
        assert!(TcpStream::connect(live.address).await.is_err());
        let expected: Vec<&str> = [
            (firewall, "firewall started"),
            (tracing, "tracing started"),
            (tracing, "tracing stopped"),
            (firewall, "firewall stopped"),
        ]
        .into_iter()
        .filter_map(|(runs, line)| runs.then_some(line))
        .collect();
        assert_eq!(agent.log(), expected);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_last_policy_is_back_before_the_local_api_and_without_a_control_plane() {
    let agent = Agent::new();
    let record = r#"{"version":1,"generation":4,"saved_at":"2025-01-02T03:04:05Z","ebpf_state":{"blocklist":[{"ip":"192.0.2.1"}]}}"#;
    save(&agent.state_file(), record);
    let firewall = fakes::firewall();
    let launch = agent.launch(agent.firewall(firewall.clone()), broken());
    let live = agent.run(launch, &agent.token_file()).await;
    assert_eq!(get(live.address, "/healthz", None).await, 200);
    assert_eq!(firewall.blocklist(0).unwrap()[0].ip, "192.0.2.1");
    agent.stop.cancel();
    live.run.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn the_control_plane_is_looked_up_while_the_firewall_loads() {
    let agent = Agent::new();
    let (answered, answer) = std::sync::mpsc::channel();
    let work = agent.work("firewall stopped", None);
    let load: Starter<Firewall> = Box::new(move || {
        // Only a lookup that runs beside this load can answer during it.
        answer.recv_timeout(Duration::from_secs(5))?;
        Ok(Started {
            part: fakes::firewall(),
            work,
        })
    });
    let mut launch = agent.launch(Some(load), None);
    launch.control_plane = Box::pin(async move {
        answered.send(()).unwrap();
        Vec::new()
    });
    agent.stop.cancel();
    run_parts(launch, agent.stop.clone()).await.unwrap();
    assert_eq!(agent.log(), ["firewall stopped"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_damaged_policy_file_leaves_the_start_up_config() {
    let agent = Agent::new();
    save(&agent.state_file(), "{");
    let firewall = fakes::firewall();
    let launch = agent.launch(agent.firewall(firewall.clone()), None);
    let live = agent.run(launch, &agent.token_file()).await;
    assert_eq!(get(live.address, "/healthz", None).await, 200);
    assert!(firewall.blocklist(0).unwrap().is_empty());
    agent.stop.cancel();
    live.run.await.unwrap().unwrap();
}

/// As the agent writes it: it reads only a file that is private to it.
fn save(path: &Path, record: &str) {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::write(path, record).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_token_that_cannot_be_written_closes_the_local_api_and_nothing_else() {
    let agent = Agent::new();
    let launch = agent.launch(agent.firewall(fakes::firewall()), None);
    let live = agent
        .run(launch, Path::new("/proc/nowhere/host-agent.token"))
        .await;
    assert_eq!(get(live.address, "/healthz", None).await, 200);
    assert_eq!(get(live.address, "/api/ebpf/status", Some("")).await, 401);
    agent.stop.cancel();
    live.run.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_dead_event_reader_ends_the_run_with_an_error_and_a_clean_stop() {
    let agent = Agent::new();
    let launch = agent.launch(agent.firewall(fakes::firewall()), agent.tracing());
    let live = agent.run(launch, &agent.token_file()).await;
    assert_eq!(get(live.address, "/healthz", None).await, 200);
    agent.reader_failed.store(true, Ordering::Relaxed);
    let error = live.run.await.unwrap().unwrap_err();
    assert!(error.to_string().contains("event reader"), "{error}");
    assert_eq!(agent.log()[2..], ["tracing stopped", "firewall stopped"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_control_plane_out_of_reach_changes_nothing_on_the_host() {
    let agent = Agent::new();
    let mut launch = agent.launch(agent.firewall(fakes::firewall()), agent.tracing());
    let missing = PathBuf::from("/nonexistent/client.pem");
    launch.control = Some(StreamSettings {
        server: "127.0.0.1:1".into(),
        server_name: None,
        tls: TlsFiles {
            cert: missing.clone(),
            key: missing.clone(),
            ca: missing,
        },
        agent_name: "edge-1".into(),
        hostname: "edge-1".into(),
        host_key: "key".into(),
        version: "1.2.3",
    });
    let live = agent.run(launch, &agent.token_file()).await;
    assert_eq!(get(live.address, "/healthz", None).await, 200);
    let stopping = Instant::now();
    agent.stop.cancel();
    live.run.await.unwrap().unwrap();
    assert!(stopping.elapsed() < Duration::from_secs(4));
    assert_eq!(agent.log()[2..], ["tracing stopped", "firewall stopped"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stop_during_the_start_still_takes_everything_down() {
    let agent = Agent::new();
    agent.stop.cancel();
    let launch = agent.launch(agent.firewall(fakes::firewall()), agent.tracing());
    run_parts(launch, agent.stop.clone()).await.unwrap();
    assert_eq!(
        agent.log(),
        [
            "firewall started",
            "tracing started",
            "tracing stopped",
            "firewall stopped"
        ]
    );
}
